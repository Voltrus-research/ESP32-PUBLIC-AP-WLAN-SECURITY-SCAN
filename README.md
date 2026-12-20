# ESP32-S3 Wi-Fi Security Research Prototype
A university-oriented embedded-systems project exploring Wi-Fi scanning, low-level frame handling, and communication between an ESP32-S3 and an external host. The firmware is written in C for Espressif's ESP-IDF and uses FreeRTOS tasks to coordinate its radio, display, input, and serial interfaces.
![Prototype screenshot](Screenshot_2026-12-21_01-31-17.png)
## Project overview
![Project Screenshot](Screenshot_2026-12-21_01-31-17.png) 

The firmware scans nearby access points and presents the results on a small OLED. A joystick provides a local menu, while a UART connection exchanges status and data with a separate host. The code combines ESP-IDF Wi-Fi and networking APIs with custom display rendering, GPIO input, and concurrent FreeRTOS tasks.
**Important:** despite the repository name, this is not a passive-only scanner. The current source includes active Wi-Fi disconnection behavior and captures authentication-related material for transfer to the host. It can also accept a candidate passphrase from that host and attempt a connection. These capabilities can disrupt networks and expose sensitive data.
## What the firmware demonstrates
- Embedded C development with ESP-IDF and FreeRTOS.
- Wi-Fi scanning and access-point metadata handling.
- A custom text interface for a 128×64 I2C OLED and GPIO joystick input.
- UART messaging between the ESP32-S3 and an external host.
- Coordination of radio, user-interface, and serial tasks.
The repository contains only the ESP32-S3 firmware. The external host software and its protocol implementation are not included, so the complete system cannot be reproduced from this repository alone.
## Hardware and software context
The source targets an ESP32-S3 and assumes an attached I2C OLED, a five-direction joystick, and a UART-connected host. GPIO assignments and other board-specific settings are hard-coded near the top of `main.c`; verify these against the intended hardware before any authorized, isolated research use.
The build configuration references ESP-IDF through `IDF_PATH`. No ESP-IDF version is pinned in the repository.
## Build guide and current limitations
**A reproducible build guide is not available for this checkout.** Although the root `CMakeLists.txt` starts an ESP-IDF project, `main.c` is at the repository root rather than in the conventional `main/` component, and the repository does not include a component `CMakeLists.txt`, dependency manifest, or checked-in `sdkconfig`. As a result, the project layout and build configuration are incomplete for a standard ESP-IDF build.
In addition, this firmware contains active disconnection and authentication-capture functionality. This README therefore does not provide instructions for compiling, flashing, or operating that functionality. Before publishing a build guide for academic evaluation, make the project passive-only or otherwise remove those active capabilities, add a reproducible ESP-IDF project structure and configuration, and document a controlled test setup that uses only networks and devices for which you have explicit authorization.
## Responsible research
Use this code only in an isolated environment with explicit authorization from the network and device owners. Do not test against public, campus, workplace, or other third-party networks. Captured authentication material and any candidate credentials are sensitive: do not collect, retain, or share them outside an approved research plan.
This is a research prototype, not a production security tool. Its current implementation should not be treated as a validated assessment, and the repository does not include a threat model, test suite, or complete host-side application.
## License
This project is distributed under the [MIT License](LICENSE).

