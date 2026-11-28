/*
 * doorlock.c - Biometric door lock controller
 *
 * Features
 *   - Fingerprint and face recognition
 *   - Four auth modes: fingerprint only, face only, either, or both (2FA)
 *   - Electric lock relay with auto-relock (waits for the door to close)
 *   - Alarm: failed attempts, forced entry, tamper, face spoofing
 *   - Escalating lockout after repeated failures
 *   - Door-left-open warning
 *   - Inside exit button always releases the lock (safe egress)
 *   - Admin PIN (salted hash) for disarming the alarm and the admin menu
 *   - User database, config and access log persisted to files
 *
 * Build:  make        Run:  ./doorlock
 */
#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "hal.h"

/* ------------------------------------------------------------------ */
/* Tunables                                                            */
/* ------------------------------------------------------------------ */
#define MAX_USERS              50
#define NAME_LEN               32
#define USERS_FILE             "users.dat"
#define CONFIG_FILE            "config.dat"
#define LOG_FILE               "access.log"
#define DEFAULT_PIN            "1234"

#define POLL_MS                200   /* main loop tick */
#define UNLOCK_SECONDS         5     /* how long the lock stays released */
#define TWO_FACTOR_WINDOW      15    /* seconds to present the 2nd factor */
#define DOOR_AJAR_SECONDS      30    /* warn if door left open this long */
#define ALARM_SECONDS          60    /* siren auto-silences after this */
#define MAX_FAILED_ATTEMPTS    3
#define LOCKOUT_BASE_SECONDS   30    /* doubles each consecutive lockout */
#define LOCKOUT_MAX_SECONDS    600

#define FINGER_THRESHOLD       60    /* min fingerprint match score */
#define FACE_THRESHOLD         75    /* min face match score */

/* ------------------------------------------------------------------ */
/* Types and state                                                     */
/* ------------------------------------------------------------------ */
typedef enum { AUTH_FINGER_ONLY = 0, AUTH_FACE_ONLY, AUTH_EITHER, AUTH_BOTH } auth_mode_t;
typedef enum { ST_LOCKED = 0, ST_UNLOCKED, ST_LOCKOUT } state_t;
typedef enum { FACTOR_NONE = 0, FACTOR_FINGER = 1, FACTOR_FACE = 2 } factor_t;

typedef struct {
    bool     used;
    int      id;
    char     name[NAME_LEN];
    uint32_t finger_tpl;   /* 0 = not enrolled */
    uint32_t face_tpl;     /* 0 = not enrolled */
} user_t;

typedef struct {
    auth_mode_t mode;
    uint32_t    pin_salt;
    uint32_t    pin_hash;
    bool        default_pin;
} config_t;

static const char *mode_names[] = {
    "Fingerprint only",
    "Face only",
    "Fingerprint OR face",
    "Fingerprint AND face (2-factor)"
};

static user_t   users[MAX_USERS];
static config_t cfg;

static state_t  state = ST_LOCKED;
static time_t   unlock_until;
static time_t   lockout_until;
static int      failed_attempts;
static int      lockout_count;

static bool     alarm_active;
static time_t   alarm_until;

static time_t   ajar_next_warn;

static int      pending_user = -1;     /* 2FA: user who passed factor 1 */
static unsigned pending_factors;
static time_t   pending_until;

/* ------------------------------------------------------------------ */
/* Logging                                                             */
/* ------------------------------------------------------------------ */
static void log_event(const char *fmt, ...)
{
    char msg[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);

    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    char ts[32];
    strftime(ts, sizeof ts, "%Y-%m-%d %H:%M:%S", &tm);

    printf("[%s] %s\n", ts, msg);
    fflush(stdout);

    FILE *f = fopen(LOG_FILE, "a");
    if (f) {
        fprintf(f, "[%s] %s\n", ts, msg);
        fclose(f);
    }
}

/* ------------------------------------------------------------------ */
/* PIN handling                                                        */
/* Salted, iterated FNV-1a. Good enough to keep the PIN out of plain   */
/* text in config.dat; use a real KDF (e.g. Argon2/PBKDF2) in a        */
/* production product.                                                 */
/* ------------------------------------------------------------------ */
static uint32_t pin_hash(uint32_t salt, const char *pin)
{
    uint32_t h = 2166136261u ^ salt;
    for (int round = 0; round < 1000; round++) {
        for (const char *p = pin; *p; p++) {
            h ^= (uint8_t)*p;
            h *= 16777619u;
        }
    }
    return h;
}

static bool pin_is_valid(const char *pin)
{
    size_t n = strlen(pin);
    if (n < 4 || n > 8) return false;
    for (size_t i = 0; i < n; i++)
        if (!isdigit((unsigned char)pin[i])) return false;
    return true;
}

/* ------------------------------------------------------------------ */
/* Persistence                                                         */
/* ------------------------------------------------------------------ */
static void config_save(void)
{
    FILE *f = fopen(CONFIG_FILE, "w");
    if (!f) { log_event("ERROR: cannot write %s", CONFIG_FILE); return; }
    fprintf(f, "%d %" PRIu32 " %" PRIu32 " %d\n",
            (int)cfg.mode, cfg.pin_salt, cfg.pin_hash, cfg.default_pin ? 1 : 0);
    fclose(f);
}

static void config_load(void)
{
    FILE *f = fopen(CONFIG_FILE, "r");
    int mode = 0, def = 0;
    if (f && fscanf(f, "%d %" SCNu32 " %" SCNu32 " %d",
                    &mode, &cfg.pin_salt, &cfg.pin_hash, &def) == 4 &&
        mode >= AUTH_FINGER_ONLY && mode <= AUTH_BOTH) {
        cfg.mode = (auth_mode_t)mode;
        cfg.default_pin = def != 0;
        fclose(f);
        return;
    }
    if (f) fclose(f);

    /* First run: defaults */
    cfg.mode = AUTH_EITHER;
    cfg.pin_salt = (uint32_t)rand();
    cfg.pin_hash = pin_hash(cfg.pin_salt, DEFAULT_PIN);
    cfg.default_pin = true;
    config_save();
}

static void users_save(void)
{
    FILE *f = fopen(USERS_FILE, "w");
    if (!f) { log_event("ERROR: cannot write %s", USERS_FILE); return; }
    for (int i = 0; i < MAX_USERS; i++) {
        const user_t *u = &users[i];
        if (u->used)
            fprintf(f, "%d|%" PRIu32 "|%" PRIu32 "|%s\n",
                    u->id, u->finger_tpl, u->face_tpl, u->name);
    }
    fclose(f);
}

static void users_load(void)
{
    FILE *f = fopen(USERS_FILE, "r");
    if (!f) return;
    char line[128];
    while (fgets(line, sizeof line, f)) {
        user_t u = {0};
        if (sscanf(line, "%d|%" SCNu32 "|%" SCNu32 "|%31[^\r\n]",
                   &u.id, &u.finger_tpl, &u.face_tpl, u.name) == 4 &&
            u.id >= 1 && u.id <= MAX_USERS) {
            u.used = true;
            users[u.id - 1] = u;
        }
    }
    fclose(f);
}

static int user_count(void)
{
    int n = 0;
    for (int i = 0; i < MAX_USERS; i++) n += users[i].used;
    return n;
}

static int find_user_by_template(factor_t f, uint32_t tpl)
{
    if (tpl == 0) return -1;
    for (int i = 0; i < MAX_USERS; i++) {
        if (!users[i].used) continue;
        uint32_t t = (f == FACTOR_FINGER) ? users[i].finger_tpl : users[i].face_tpl;
        if (t == tpl) return i;
    }
    return -1;
}

/* ------------------------------------------------------------------ */
/* Alarm                                                               */
/* ------------------------------------------------------------------ */
static void alarm_start(const char *reason)
{
    alarm_until = time(NULL) + ALARM_SECONDS;
    if (!alarm_active) {
        alarm_active = true;
        hal_buzzer_set(true);
        hal_led_set(LED_RED, true);
    }
    log_event("*** ALARM: %s *** (enter PIN on keypad to disarm)", reason);
}

static void alarm_stop(const char *reason)
{
    if (!alarm_active) return;
    alarm_active = false;
    hal_buzzer_set(false);
    if (state != ST_LOCKOUT) hal_led_set(LED_RED, false);
    log_event("Alarm stopped (%s)", reason);
}

/* ------------------------------------------------------------------ */
/* Lock control                                                        */
/* ------------------------------------------------------------------ */
static void clear_pending(void)
{
    pending_user = -1;
    pending_factors = 0;
    hal_led_set(LED_YELLOW, false);
}

static void lock_door(const char *reason)
{
    state = ST_LOCKED;
    hal_lock_set(true);
    hal_led_set(LED_GREEN, false);
    log_event("Door locked (%s)", reason);
}

static void unlock_door(void)
{
    state = ST_UNLOCKED;
    unlock_until = time(NULL) + UNLOCK_SECONDS;
    hal_lock_set(false);
    hal_led_set(LED_GREEN, true);
    hal_led_set(LED_RED, alarm_active);
}

static void grant_access(int uidx, const char *method)
{
    failed_attempts = 0;
    lockout_count = 0;
    clear_pending();
    unlock_door();
    hal_buzzer_beep(1);
    log_event("ACCESS GRANTED: %s (user #%d) via %s - unlocked for %d s",
              users[uidx].name, users[uidx].id, method, UNLOCK_SECONDS);
}

static void deny_access(const char *fmt, ...)
{
    char msg[160];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);

    failed_attempts++;
    clear_pending();
    hal_buzzer_beep(3);
    log_event("ACCESS DENIED: %s (failed attempt %d/%d)",
              msg, failed_attempts, MAX_FAILED_ATTEMPTS);

    if (failed_attempts >= MAX_FAILED_ATTEMPTS) {
        int secs = LOCKOUT_BASE_SECONDS << lockout_count;
        if (secs > LOCKOUT_MAX_SECONDS) secs = LOCKOUT_MAX_SECONDS;
        if (lockout_count < 8) lockout_count++;
        failed_attempts = 0;

        state = ST_LOCKOUT;
        lockout_until = time(NULL) + secs;
        hal_led_set(LED_RED, true);
        log_event("LOCKOUT: scanners disabled for %d seconds", secs);
        alarm_start("too many failed attempts");
    }
}

/* Can a biometric scan be accepted right now? */
static bool scanning_allowed(void)
{
    time_t now = time(NULL);
    if (alarm_active) {
        puts("System is in ALARM. Enter the admin PIN on the keypad to disarm.");
        return false;
    }
    if (state == ST_LOCKOUT) {
        printf("Locked out - try again in %ld s.\n", (long)(lockout_until - now));
        return false;
    }
    if (state == ST_UNLOCKED) {
        puts("Door is already unlocked.");
        return false;
    }
    return true;
}

/* ------------------------------------------------------------------ */
/* Authentication                                                      */
/* ------------------------------------------------------------------ */
static void handle_factor(factor_t f, int uidx)
{
    const char *fname = (f == FACTOR_FINGER) ? "fingerprint" : "face";

    if (cfg.mode != AUTH_BOTH) {
        grant_access(uidx, fname);
        return;
    }

    /* 2-factor: both factors must belong to the same user within the window */
    time_t now = time(NULL);
    if (pending_user >= 0 && now <= pending_until) {
        if (pending_user != uidx) {
            deny_access("2FA mismatch - %s belongs to a different user", fname);
            return;
        }
        pending_factors |= (unsigned)f;
    } else {
        pending_user = uidx;
        pending_factors = (unsigned)f;
        pending_until = now + TWO_FACTOR_WINDOW;
    }

    if (pending_factors == (FACTOR_FINGER | FACTOR_FACE)) {
        grant_access(uidx, "fingerprint + face");
    } else {
        hal_led_set(LED_YELLOW, true);
        hal_buzzer_beep(1);
        log_event("2FA step 1/2 OK for %s - now present your %s within %d s",
                  users[uidx].name,
                  (pending_factors & FACTOR_FINGER) ? "face" : "fingerprint",
                  TWO_FACTOR_WINDOW);
    }
}

static void on_finger(void)
{
    if (!scanning_allowed()) return;
    if (cfg.mode == AUTH_FACE_ONLY) {
        puts("Fingerprint is disabled in the current mode (face only).");
        return;
    }

    scan_result_t r;
    scan_status_t s = hal_fingerprint_scan(&r);
    if (s == SCAN_ERROR) {
        log_event("Fingerprint sensor error / scan cancelled");
        return;
    }
    if (s != SCAN_OK || r.score < FINGER_THRESHOLD) {
        deny_access("fingerprint not recognised (score %d)", r.score);
        return;
    }
    int u = find_user_by_template(FACTOR_FINGER, r.template_id);
    if (u < 0) {
        deny_access("fingerprint template #%" PRIu32 " not assigned to a user", r.template_id);
        return;
    }
    handle_factor(FACTOR_FINGER, u);
}

static void on_face(void)
{
    if (!scanning_allowed()) return;
    if (cfg.mode == AUTH_FINGER_ONLY) {
        puts("Face recognition is disabled in the current mode (fingerprint only).");
        return;
    }

    scan_result_t r;
    scan_status_t s = hal_face_scan(&r);
    if (s == SCAN_ERROR) {
        log_event("Camera error / scan cancelled");
        return;
    }
    if (!r.live) {
        deny_access("face liveness check failed");
        alarm_start("possible face spoof (photo/screen) detected");
        return;
    }
    if (s != SCAN_OK || r.score < FACE_THRESHOLD) {
        deny_access("face not recognised (score %d)", r.score);
        return;
    }
    int u = find_user_by_template(FACTOR_FACE, r.template_id);
    if (u < 0) {
        deny_access("face template #%" PRIu32 " not assigned to a user", r.template_id);
        return;
    }
    handle_factor(FACTOR_FACE, u);
}

/* ------------------------------------------------------------------ */
/* Door sensor, exit button, tamper                                    */
/* ------------------------------------------------------------------ */
static void on_door_opened(void)
{
    ajar_next_warn = time(NULL) + DOOR_AJAR_SECONDS;
    if (state == ST_UNLOCKED)
        log_event("Door opened");
    else
        alarm_start("FORCED ENTRY - door opened while locked");
}

static void on_door_closed(void)
{
    log_event("Door closed");
    if (state == ST_UNLOCKED && time(NULL) >= unlock_until)
        lock_door("auto-relock");
}

static void on_exit_button(void)
{
    /* Egress is always allowed, even during alarm or lockout (fire safety). */
    unlock_door();
    log_event("Exit button pressed - unlocked for %d s", UNLOCK_SECONDS);
}

/* ------------------------------------------------------------------ */
/* Admin menu                                                          */
/* ------------------------------------------------------------------ */
static bool ask(const char *prompt, char *buf, size_t len)
{
    return hal_keypad_read(prompt, buf, len, false);
}

static bool ask_yes(const char *prompt)
{
    char b[8];
    if (!ask(prompt, b, sizeof b)) return false;
    return tolower((unsigned char)b[0]) == 'y';
}

static void admin_list_users(void)
{
    printf("\n  %-4s %-24s %-12s %-12s\n", "ID", "Name", "Fingerprint", "Face");
    printf("  ---- ------------------------ ------------ ------------\n");
    int n = 0;
    for (int i = 0; i < MAX_USERS; i++) {
        const user_t *u = &users[i];
        if (!u->used) continue;
        char fp[16] = "-", fc[16] = "-";
        if (u->finger_tpl) snprintf(fp, sizeof fp, "#%" PRIu32, u->finger_tpl);
        if (u->face_tpl)   snprintf(fc, sizeof fc, "#%" PRIu32, u->face_tpl);
        printf("  %-4d %-24s %-12s %-12s\n", u->id, u->name, fp, fc);
        n++;
    }
    if (!n) puts("  (no users enrolled)");
    printf("  Auth mode: %s\n", mode_names[cfg.mode]);
}

static void admin_enroll(void)
{
    int slot = -1;
    for (int i = 0; i < MAX_USERS; i++)
        if (!users[i].used) { slot = i; break; }
    if (slot < 0) { puts("User database is full."); return; }

    user_t u = {0};
    u.id = slot + 1;
    if (!ask("Name: ", u.name, sizeof u.name) || !u.name[0]) {
        puts("Cancelled.");
        return;
    }
    for (char *p = u.name; *p; p++)
        if (*p == '|') *p = '_';

    if (ask_yes("Enroll fingerprint? (y/n): ")) {
        if (hal_fingerprint_enroll(&u.finger_tpl) != SCAN_OK) {
            puts("Fingerprint enrollment failed.");
            u.finger_tpl = 0;
        }
    }
    if (ask_yes("Enroll face? (y/n): ")) {
        if (hal_face_enroll(&u.face_tpl) != SCAN_OK) {
            puts("Face enrollment failed.");
            u.face_tpl = 0;
        }
    }
    if (!u.finger_tpl && !u.face_tpl) {
        puts("No biometrics enrolled - user not saved.");
        return;
    }
    if (cfg.mode == AUTH_BOTH && (!u.finger_tpl || !u.face_tpl))
        puts("Note: 2-factor mode is on - this user needs BOTH to get in.");

    u.used = true;
    users[slot] = u;
    users_save();
    log_event("ADMIN: enrolled user #%d '%s' (fingerprint:%s face:%s)",
              u.id, u.name, u.finger_tpl ? "yes" : "no", u.face_tpl ? "yes" : "no");
}

static void admin_delete(void)
{
    char b[8];
    admin_list_users();
    if (!ask("User ID to delete: ", b, sizeof b)) return;
    int id = atoi(b);
    if (id < 1 || id > MAX_USERS || !users[id - 1].used) {
        puts("No such user.");
        return;
    }
    user_t *u = &users[id - 1];
    if (!ask_yes("Are you sure? (y/n): ")) return;

    if (u->finger_tpl) hal_fingerprint_delete(u->finger_tpl);
    if (u->face_tpl)   hal_face_delete(u->face_tpl);
    log_event("ADMIN: deleted user #%d '%s'", u->id, u->name);
    memset(u, 0, sizeof *u);
    users_save();
}

static void admin_set_mode(void)
{
    char b[8];
    puts("");
    for (int i = 0; i <= AUTH_BOTH; i++)
        printf("  %d) %s%s\n", i + 1, mode_names[i], (int)cfg.mode == i ? "  <- current" : "");
    if (!ask("Choose mode: ", b, sizeof b)) return;
    int m = atoi(b) - 1;
    if (m < AUTH_FINGER_ONLY || m > AUTH_BOTH) { puts("Invalid choice."); return; }
    cfg.mode = (auth_mode_t)m;
    config_save();
    clear_pending();
    log_event("ADMIN: auth mode set to '%s'", mode_names[cfg.mode]);
}

static void admin_change_pin(void)
{
    char a[16], b[16];
    if (!hal_keypad_read("New PIN (4-8 digits): ", a, sizeof a, true)) return;
    if (!pin_is_valid(a)) { puts("PIN must be 4-8 digits."); return; }
    if (!hal_keypad_read("Repeat new PIN: ", b, sizeof b, true)) return;
    if (strcmp(a, b) != 0) { puts("PINs do not match."); return; }

    cfg.pin_salt = (uint32_t)rand();
    cfg.pin_hash = pin_hash(cfg.pin_salt, a);
    cfg.default_pin = false;
    config_save();
    memset(a, 0, sizeof a);
    memset(b, 0, sizeof b);
    log_event("ADMIN: PIN changed");
}

static void admin_show_log(void)
{
    enum { TAIL = 15 };
    char lines[TAIL][256];
    int count = 0;
    FILE *f = fopen(LOG_FILE, "r");
    if (!f) { puts("Log is empty."); return; }
    char buf[256];
    while (fgets(buf, sizeof buf, f)) {
        strcpy(lines[count % TAIL], buf);
        count++;
    }
    fclose(f);
    int start = count > TAIL ? count - TAIL : 0;
    printf("\n--- last %d log entries ---\n", count - start);
    for (int i = start; i < count; i++)
        fputs(lines[i % TAIL], stdout);
}

static void admin_menu(void)
{
    log_event("ADMIN: logged in");
    for (;;) {
        char b[8];
        puts("\n===== ADMIN MENU =====");
        puts("  1) List users");
        puts("  2) Enroll new user");
        puts("  3) Delete user");
        puts("  4) Set authentication mode");
        puts("  5) Change admin PIN");
        puts("  6) Unlock door now");
        puts("  7) Show access log");
        puts("  0) Exit admin menu");
        if (!ask("Choice: ", b, sizeof b)) break;

        switch (b[0]) {
        case '1': admin_list_users(); break;
        case '2': admin_enroll(); break;
        case '3': admin_delete(); break;
        case '4': admin_set_mode(); break;
        case '5': admin_change_pin(); break;
        case '6':
            unlock_door();
            log_event("ADMIN: manual unlock for %d s", UNLOCK_SECONDS);
            log_event("ADMIN: logged out");
            return;
        case '7': admin_show_log(); break;
        case '0':
            log_event("ADMIN: logged out");
            return;
        default: puts("Invalid choice."); break;
        }
    }
}

/* ------------------------------------------------------------------ */
/* Keypad                                                              */
/* ------------------------------------------------------------------ */
static void on_keypad(void)
{
    if (state == ST_LOCKOUT && !alarm_active) {
        printf("Keypad locked out - try again in %ld s.\n",
               (long)(lockout_until - time(NULL)));
        return;
    }

    char pin[16];
    if (!hal_keypad_read("Enter PIN: ", pin, sizeof pin, true)) return;
    bool ok = pin_hash(cfg.pin_salt, pin) == cfg.pin_hash;
    memset(pin, 0, sizeof pin);

    if (!ok) {
        deny_access("wrong PIN");
        return;
    }

    failed_attempts = 0;
    if (alarm_active || state == ST_LOCKOUT) {
        alarm_stop("disarmed with PIN");
        if (state == ST_LOCKOUT) {
            state = ST_LOCKED;
            lockout_count = 0;
            hal_led_set(LED_RED, false);
            log_event("Lockout cleared by admin");
        }
        return;
    }
    admin_menu();
}

/* ------------------------------------------------------------------ */
/* Timers                                                              */
/* ------------------------------------------------------------------ */
static void tick(void)
{
    time_t now = time(NULL);

    if (state == ST_UNLOCKED && now >= unlock_until) {
        if (!hal_door_is_open()) {
            lock_door("auto-relock");
        } else if (now >= ajar_next_warn) {
            ajar_next_warn = now + DOOR_AJAR_SECONDS;
            hal_buzzer_beep(3);
            log_event("WARNING: door has been left open - please close it");
        }
    }

    if (state == ST_LOCKOUT && now >= lockout_until) {
        state = ST_LOCKED;
        if (!alarm_active) hal_led_set(LED_RED, false);
        log_event("Lockout ended - scanners re-enabled");
    }

    if (alarm_active && now >= alarm_until)
        alarm_stop("siren timeout - event kept in log");

    if (pending_user >= 0 && now > pending_until) {
        log_event("2FA timed out - start again");
        clear_pending();
    }
}

/* ------------------------------------------------------------------ */
/* Main                                                                */
/* ------------------------------------------------------------------ */
int main(void)
{
    if (hal_init() != 0) {
        fprintf(stderr, "Hardware initialisation failed\n");
        return 1;
    }

    config_load();
    users_load();

    hal_lock_set(true);
    state = ST_LOCKED;
    log_event("System started - mode: %s, %d user(s) enrolled",
              mode_names[cfg.mode], user_count());
    if (cfg.default_pin)
        log_event("WARNING: default admin PIN (%s) in use - change it in the admin menu",
                  DEFAULT_PIN);
    if (hal_door_is_open())
        log_event("WARNING: door is open at startup");

    bool running = true;
    while (running) {
        switch (hal_poll_event(POLL_MS)) {
        case EVT_FINGER_TOUCH:  on_finger();      break;
        case EVT_FACE_DETECTED: on_face();        break;
        case EVT_DOOR_OPENED:   on_door_opened(); break;
        case EVT_DOOR_CLOSED:   on_door_closed(); break;
        case EVT_KEYPAD:        on_keypad();      break;
        case EVT_EXIT_BUTTON:   on_exit_button(); break;
        case EVT_TAMPER:        alarm_start("TAMPER - enclosure opened"); break;
        case EVT_QUIT:          running = false;  break;
        case EVT_NONE:
        default:                                  break;
        }
        tick();
    }

    hal_buzzer_set(false);
    hal_lock_set(true);   /* fail-secure on shutdown */
    log_event("System shut down");
    hal_shutdown();
    return 0;
}
