/*
 * hal.h - Hardware Abstraction Layer for the biometric door lock.
 *
 * The door-lock logic (doorlock.c) only talks to hardware through these
 * functions. hal_sim.c implements them as a terminal simulation; to run on
 * a real board (Raspberry Pi, ESP32, STM32...), write a hal_<board>.c that
 * implements the same functions and link it instead.
 */
#ifndef HAL_H
#define HAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Things that can happen at the door. */
typedef enum {
    EVT_NONE = 0,
    EVT_FINGER_TOUCH,   /* finger placed on fingerprint sensor (touch IRQ) */
    EVT_FACE_DETECTED,  /* camera / PIR detected a face in front of the door */
    EVT_DOOR_OPENED,    /* magnetic door contact opened */
    EVT_DOOR_CLOSED,    /* magnetic door contact closed */
    EVT_KEYPAD,         /* someone started typing on the keypad */
    EVT_EXIT_BUTTON,    /* request-to-exit button on the inside */
    EVT_TAMPER,         /* enclosure tamper switch */
    EVT_QUIT            /* shut the program down */
} hal_event_t;

typedef enum {
    SCAN_OK = 0,        /* a stored template matched */
    SCAN_NO_MATCH,      /* image captured but nothing matched */
    SCAN_ERROR          /* sensor fault / timeout / cancelled */
} scan_status_t;

typedef struct {
    uint32_t template_id;  /* sensor-side template slot, 0 = none */
    int      score;        /* match confidence 0..100 */
    bool     live;         /* liveness / anti-spoof check passed */
} scan_result_t;

typedef enum { LED_GREEN = 0, LED_RED, LED_YELLOW } hal_led_t;

/* Lifecycle */
int         hal_init(void);
void        hal_shutdown(void);
hal_event_t hal_poll_event(int timeout_ms);

/* Fingerprint sensor (e.g. R307 / AS608 / GT-521F over UART) */
scan_status_t hal_fingerprint_scan(scan_result_t *out);
scan_status_t hal_fingerprint_enroll(uint32_t *template_id);
bool          hal_fingerprint_delete(uint32_t template_id);

/* Face recognition (camera + recognition engine or a face module) */
scan_status_t hal_face_scan(scan_result_t *out);
scan_status_t hal_face_enroll(uint32_t *template_id);
bool          hal_face_delete(uint32_t template_id);

/* Actuators and sensors */
void hal_lock_set(bool locked);          /* relay -> electric strike / maglock */
bool hal_door_is_open(void);             /* reed switch */
void hal_buzzer_set(bool on);            /* alarm siren on/off */
void hal_buzzer_beep(int count);         /* short feedback beeps */
void hal_led_set(hal_led_t led, bool on);

/* Keypad / text input (PINs and the admin menu). Returns false on EOF. */
bool hal_keypad_read(const char *prompt, char *buf, size_t len, bool hidden);

#endif /* HAL_H */
