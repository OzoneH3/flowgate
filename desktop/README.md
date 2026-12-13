# Qt development client

This directory contains a separate Qt client for development and tests.
The standalone package ships the [Electron desktop](../electron/README.md)
and [terminal client](../docs/TUI.md).

From the repository root, use a C++17 compiler, CMake 3.20 or newer,
Qt 6 Widgets, Network and Test, and the Go build dependencies.

| Goal | Command |
| --- | --- |
| Compile the client and fixtures | `scripts/build.sh desktop` |
| Open the client with its own observer | `scripts/run-desktop.sh` |
| Change the observer delay | `scripts/run-desktop.sh --interval 3s` |
| Run the focused checks | `scripts/checks/check-desktop.sh` |

The [launch script](../scripts/run-desktop.py) creates a private monitor
socket and points the control client at `/run/flowgate-api/control.sock`.
Live control depends on the selected controller and user permissions.
Treat any explicit activation as a real change. Close the window to end
the private session.

The focused check defaults to offscreen Qt. It exercises widgets and
backend tests. Use an actual graphical session for window placement, focus
or keyboard verification. See the [test guide](../scripts/README.md).
