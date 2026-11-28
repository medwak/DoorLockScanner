# Biometric Door Lock (C)

Fingerprint + face door lock with alarm, written in C.

## Files
| File | What it is |
|---|---|
| `doorlock.c` | Lock logic: authentication, 2FA, alarm, lockout, admin menu, logging |
| `hal.h` | Hardware interface the logic uses (sensors, relay, siren, LEDs, keypad) |
| `hal_sim.c` | Terminal simulator of that hardware, so you can run it on any Linux/macOS PC |
| `Makefile` | `make` builds, `make reset` wipes users/config/log |

## Run
```
make
./doorlock
```
Default admin PIN is **1234**, so change it first (`k`, then option 5).

Simulator keys: `f` fingerprint, `c` camera/face, `o` open/close door, `e` exit button,
`k` keypad, `t` tamper, `q` quit. At the face prompt, type `photo:<label>` to simulate a spoof.

## Behaviour
- **Auth modes:** fingerprint only, face only, either, or both (2FA, same user within 15 s)
- **Unlock:** relay released for 5 s, re-locks only after the door is closed
- **Alarm triggers:** 3 failed attempts (with escalating lockout of 30 s, 60 s, 120 s and so on up to 10 min),
  door forced open while locked, tamper switch, failed face liveness check
- **Disarm:** admin PIN on the keypad (this also clears a lockout). The siren stops on its own after 60 s.
- **Door ajar:** warning beeps every 30 s if the door is left open
- **Exit button:** always unlocks from inside, even during an alarm (fire safety)
- Everything is logged to `access.log`

All timings and thresholds are `#define`s at the top of `doorlock.c`.

## Moving to real hardware
Write `hal_pi.c` (or `hal_esp32.c` and so on) that implements every function in `hal.h`, then build it
instead of `hal_sim.c`. Nothing in `doorlock.c` needs to change.

| HAL function | Typical hardware |
|---|---|
| `hal_fingerprint_*` | R307 / AS608 / GT-521F module over UART. These store templates on board and return a slot ID and score from "search" |
| `hal_face_*` | Camera plus a recognition engine. Face recognition is heavy for plain C, so the usual approach is a dedicated face-recognition module over UART, or a separate process (e.g. Python + `face_recognition`/OpenCV) that the C program talks to over a socket |
| `hal_lock_set` | GPIO → relay/MOSFET → 12 V electric strike or maglock (add a flyback diode) |
| `hal_door_is_open` | Reed switch on GPIO with pull-up |
| `hal_buzzer_*` | GPIO → transistor → 12 V siren / piezo buzzer |
| `hal_led_set` | GPIO + resistors |
| `hal_keypad_read` | 4x4 matrix keypad |
| `hal_poll_event` | Finger-touch pin, PIR or camera motion, reed switch, exit button, tamper switch, keypad |

**Fail-safe vs fail-secure:** a maglock opens when power is lost (fail-safe), while most strikes stay
locked (fail-secure). Pick based on local fire rules, and keep a mechanical key override.

**Security notes:** the PIN hash here is a demo (salted FNV). Use a real KDF, encrypted storage and a
secure boot setup for a product. On real hardware the admin menu would go behind the keypad/LCD,
or a local web page, instead of stdin.
