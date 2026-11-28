/*
 * hal_sim.c - Terminal simulation of the door hardware.
 *
 * Lets you run and test the whole lock without any sensors attached.
 * Enrolled "fingers" and "faces" are just text labels stored in
 * sim_sensors.dat, the way a real fingerprint module keeps its own
 * template memory.
 */
#define _POSIX_C_SOURCE 200809L

#include "hal.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define SIM_DB   "sim_sensors.dat"
#define SIM_MAX  128
#define LABEL_LEN 48

typedef struct {
    uint32_t id;
    char     kind;              /* 'F' fingerprint, 'C' face (camera) */
    char     label[LABEL_LEN];
} sim_tpl_t;

static sim_tpl_t tpls[SIM_MAX];
static int       ntpl;
static uint32_t  next_id = 1;

static bool door_open;
static bool lock_engaged = true;
static bool buzzer_on;
static bool leds[3];
static bool need_prompt = true;

static const char *led_names[] = { "GREEN", "RED", "YELLOW" };

/* ---------- helpers ---------- */
static bool sim_read_line(char *buf, size_t len)
{
    if (!fgets(buf, (int)len, stdin)) return false;
    size_t n = strlen(buf);
    if (n && buf[n - 1] == '\n') {
        buf[--n] = '\0';
    } else {
        int c;                                   /* discard rest of long line */
        while ((c = getchar()) != '\n' && c != EOF) {}
    }
    if (n && buf[n - 1] == '\r') buf[--n] = '\0';
    return true;
}

static void sim_save(void)
{
    FILE *f = fopen(SIM_DB, "w");
    if (!f) return;
    for (int i = 0; i < ntpl; i++)
        fprintf(f, "%c %" PRIu32 " %s\n", tpls[i].kind, tpls[i].id, tpls[i].label);
    fclose(f);
}

static void sim_load(void)
{
    FILE *f = fopen(SIM_DB, "r");
    if (!f) return;
    char line[96];
    while (ntpl < SIM_MAX && fgets(line, sizeof line, f)) {
        sim_tpl_t t = {0};
        if (sscanf(line, "%c %" SCNu32 " %47[^\r\n]", &t.kind, &t.id, t.label) == 3) {
            tpls[ntpl++] = t;
            if (t.id >= next_id) next_id = t.id + 1;
        }
    }
    fclose(f);
}

static int find_label(char kind, const char *label)
{
    for (int i = 0; i < ntpl; i++)
        if (tpls[i].kind == kind && strcmp(tpls[i].label, label) == 0) return i;
    return -1;
}

static scan_status_t sim_match(char kind, const char *label, scan_result_t *out)
{
    int i = find_label(kind, label);
    if (i < 0) {
        out->template_id = 0;
        out->score = rand() % 40;
        return SCAN_NO_MATCH;
    }
    out->template_id = tpls[i].id;
    out->score = 80 + rand() % 20;
    return SCAN_OK;
}

static scan_status_t sim_enroll(char kind, const char *dev, uint32_t *id)
{
    char label[LABEL_LEN], prompt[128];
    snprintf(prompt, sizeof prompt,
             "[%s] label for the new template (e.g. isaac_%s): ",
             dev, kind == 'F' ? "thumb" : "face");
    if (!hal_keypad_read(prompt, label, sizeof label, false) || !label[0])
        return SCAN_ERROR;
    if (ntpl >= SIM_MAX) { printf("[%s] template memory full\n", dev); return SCAN_ERROR; }
    if (find_label(kind, label) >= 0) { printf("[%s] already enrolled\n", dev); return SCAN_ERROR; }

    for (int s = 1; s <= 3; s++)
        printf("[%s] capture %d/3 ... OK\n", dev, s);

    tpls[ntpl].id = next_id++;
    tpls[ntpl].kind = kind;
    snprintf(tpls[ntpl].label, LABEL_LEN, "%s", label);
    *id = tpls[ntpl].id;
    ntpl++;
    sim_save();
    printf("[%s] stored as template #%" PRIu32 "\n", dev, *id);
    return SCAN_OK;
}

static bool sim_delete(char kind, uint32_t id)
{
    for (int i = 0; i < ntpl; i++) {
        if (tpls[i].kind == kind && tpls[i].id == id) {
            memmove(&tpls[i], &tpls[i + 1], (size_t)(ntpl - i - 1) * sizeof tpls[0]);
            ntpl--;
            sim_save();
            return true;
        }
    }
    return false;
}

static void print_help(void)
{
    puts("\nSimulated hardware - type a letter and press Enter:");
    puts("  f  put a finger on the fingerprint sensor");
    puts("  c  stand in front of the camera (face scan)");
    puts("  o  open / close the door (door contact sensor)");
    puts("  e  press the inside exit button");
    puts("  k  use the keypad (PIN: disarm alarm / admin menu)");
    puts("  t  trigger the tamper switch");
    puts("  h  help        q  quit");
}

/* ---------- HAL implementation ---------- */
int hal_init(void)
{
    setvbuf(stdin, NULL, _IONBF, 0);     /* keep select() and stdio in sync */
    srand((unsigned)time(NULL) ^ (unsigned)getpid());
    sim_load();
    puts("=============================================");
    puts("   BIOMETRIC DOOR LOCK  (hardware simulator)");
    puts("=============================================");
    puts("[LOCK] ENGAGED");
    print_help();
    return 0;
}

void hal_shutdown(void) {}

hal_event_t hal_poll_event(int timeout_ms)
{
    if (need_prompt) {
        printf("\n> ");
        fflush(stdout);
        need_prompt = false;
    }

    fd_set rf;
    FD_ZERO(&rf);
    FD_SET(STDIN_FILENO, &rf);
    struct timeval tv = { timeout_ms / 1000, (timeout_ms % 1000) * 1000 };
    if (select(STDIN_FILENO + 1, &rf, NULL, NULL, &tv) <= 0)
        return EVT_NONE;

    char line[64];
    if (!sim_read_line(line, sizeof line)) return EVT_QUIT;
    need_prompt = true;

    switch (line[0]) {
    case 'f': return EVT_FINGER_TOUCH;
    case 'c': return EVT_FACE_DETECTED;
    case 'o':
        door_open = !door_open;
        printf("[DOOR SENSOR] door %s\n", door_open ? "OPENED" : "CLOSED");
        return door_open ? EVT_DOOR_OPENED : EVT_DOOR_CLOSED;
    case 'e': return EVT_EXIT_BUTTON;
    case 'k': return EVT_KEYPAD;
    case 't': puts("[TAMPER SWITCH] triggered"); return EVT_TAMPER;
    case 'q': return EVT_QUIT;
    case 'h': case '?': print_help(); return EVT_NONE;
    case '\0': return EVT_NONE;
    default: puts("Unknown command (h for help)"); return EVT_NONE;
    }
}

scan_status_t hal_fingerprint_scan(scan_result_t *out)
{
    char label[LABEL_LEN];
    memset(out, 0, sizeof *out);
    out->live = true;
    if (!hal_keypad_read("[FINGERPRINT SENSOR] which finger? (label): ",
                         label, sizeof label, false))
        return SCAN_ERROR;
    return sim_match('F', label, out);
}

scan_status_t hal_fingerprint_enroll(uint32_t *id) { return sim_enroll('F', "FINGERPRINT SENSOR", id); }
bool          hal_fingerprint_delete(uint32_t id)  { return sim_delete('F', id); }

scan_status_t hal_face_scan(scan_result_t *out)
{
    char label[LABEL_LEN];
    memset(out, 0, sizeof *out);
    out->live = true;
    if (!hal_keypad_read("[CAMERA] whose face? (label; prefix 'photo:' to simulate a spoof): ",
                         label, sizeof label, false))
        return SCAN_ERROR;
    if (strncmp(label, "photo:", 6) == 0) {
        out->live = false;
        memmove(label, label + 6, strlen(label + 6) + 1);
    }
    return sim_match('C', label, out);
}

scan_status_t hal_face_enroll(uint32_t *id) { return sim_enroll('C', "CAMERA", id); }
bool          hal_face_delete(uint32_t id)  { return sim_delete('C', id); }

void hal_lock_set(bool locked)
{
    if (locked == lock_engaged) return;
    lock_engaged = locked;
    printf("[LOCK] %s\n", locked ? "ENGAGED" : "RELEASED");
}

bool hal_door_is_open(void) { return door_open; }

void hal_buzzer_set(bool on)
{
    if (on == buzzer_on) return;
    buzzer_on = on;
    printf("[SIREN] %s\n", on ? "!!! WEE-OOO WEE-OOO !!!" : "off");
}

void hal_buzzer_beep(int count)
{
    printf("[BUZZER] %s\n", count <= 1 ? "beep" : "beep-beep-beep");
}

void hal_led_set(hal_led_t led, bool on)
{
    if ((int)led < 0 || led > LED_YELLOW || leds[led] == on) return;
    leds[led] = on;
    printf("[LED] %s %s\n", led_names[led], on ? "on" : "off");
}

bool hal_keypad_read(const char *prompt, char *buf, size_t len, bool hidden)
{
    struct termios old, noecho;
    bool tty = isatty(STDIN_FILENO);
    if (hidden && tty) {
        tcgetattr(STDIN_FILENO, &old);
        noecho = old;
        noecho.c_lflag &= ~(tcflag_t)ECHO;
        tcsetattr(STDIN_FILENO, TCSANOW, &noecho);
    }
    printf("%s", prompt);
    fflush(stdout);
    bool ok = sim_read_line(buf, len);
    if (hidden && tty) {
        tcsetattr(STDIN_FILENO, TCSANOW, &old);
        putchar('\n');
    }
    if (!ok) buf[0] = '\0';
    return ok;
}
