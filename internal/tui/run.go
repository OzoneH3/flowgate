package tui

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"flowgate/internal/identity"

	"golang.org/x/sys/unix"
)

const defaultSocket = "/run/flowgate-api/daemon.sock"

func Run(args []string) error {
	f := flag.NewFlagSet("flowgate-tui", flag.ContinueOnError)
	socket := f.String("socket", defaultSocket, "FlowGate daemon Unix socket")
	demo := f.Bool("demo", false, "simulate activity and decisions offline")
	readOnly := f.Bool("read-only", false, "disable all daemon changes and decisions")
	noMouse := f.Bool("no-mouse", false, "leave mouse input to the terminal")
	theme := f.String("theme", "signal", "color theme (signal, ocean, ember, light)")
	noColor := f.Bool("no-color", os.Getenv("NO_COLOR") != "", "disable terminal colors")
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if f.NArg() != 0 {
		return fmt.Errorf("unexpected argument, use flowgate-tui --help")
	}
	if !filepath.IsAbs(*socket) {
		return fmt.Errorf("use an absolute socket path")
	}
	if *demo && *socket != defaultSocket {
		return fmt.Errorf("demo mode does not use a socket")
	}
	if os.Getenv("TERM") == "dumb" {
		return fmt.Errorf("flowgate-tui needs an interactive terminal")
	}
	m := model{readOnly: *readOnly, offlineReason: "Connecting to FlowGate…"}
	m.noMouse, m.noColor = *noMouse, *noColor || os.Getenv("NO_COLOR") != ""
	for i, p := range themes {
		if p.name == *theme {
			m.theme = i
		}
	}
	if themes[m.theme].name != *theme {
		return fmt.Errorf("unknown theme, use signal, ocean, ember or light")
	}
	var c *client
	if *demo {
		m.resetDemo(time.Now())
	} else {
		c = newClient(*socket)
	}
	err := run(&m, c, !m.noColor)
	if m.editor != nil && m.editor.stage == writing {
		fmt.Fprintln(os.Stderr, "Exited while saving. Result unknown · no retry sent.")
	}
	if m.sending != nil {
		fmt.Fprintln(os.Stderr, "Exited while awaiting a decision. Result unknown · no retry sent.")
	}
	return err
}

func size() (int, int, error) {
	d, err := unix.IoctlGetWinsize(unix.Stdout, unix.TIOCGWINSZ)
	if err != nil {
		return 0, 0, fmt.Errorf("open flowgate-tui in an interactive terminal")
	}
	return int(d.Col), int(d.Row), nil
}

func run(m *model, c *client, colors bool) error {
	defer m.temporary.stop()
	w, h, err := size()
	if err != nil {
		return err
	}
	orig, err := unix.IoctlGetTermios(unix.Stdin, unix.TCGETS)
	if err != nil {
		return fmt.Errorf("flowgate-tui needs keyboard input from a terminal")
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGTSTP)
	defer signal.Stop(stop)
	t := *orig
	t.Iflag &^= unix.IXON | unix.ICRNL | unix.INLCR
	t.Lflag &^= unix.ICANON | unix.ECHO | unix.IEXTEN
	t.Cc[unix.VMIN] = 1
	t.Cc[unix.VTIME] = 0
	if err := unix.IoctlSetTermios(unix.Stdin, unix.TCSETS, &t); err != nil {
		return err
	}
	defer unix.IoctlSetTermios(unix.Stdin, unix.TCSETS, orig)
	defer fmt.Fprint(os.Stdout, "\x1b[0m\x1b[?2004l\x1b[?25h\x1b[?1049l")
	if _, err := fmt.Fprint(os.Stdout, "\x1b[?1049h\x1b[?25l\x1b[?2004h"); err != nil {
		return err
	}
	if !m.noMouse {
		defer fmt.Fprint(os.Stdout, "\x1b[?1000l\x1b[?1006l")
		if _, err := fmt.Fprint(os.Stdout, "\x1b[?1006h\x1b[?1000h"); err != nil {
			return err
		}
	}

	var keys keyboard
	var sampler linkSampler
	if c != nil {
		sampler.namespace = identity.NetNS()
	}
	var previous *screen
	var input [512]byte
	var next, countdown, limitsExpired time.Time
	if m.demo {
		// resetDemo has already drawn the first sample.
		next = m.updated.Add(time.Second)
	}
	fds := []unix.PollFd{{Fd: int32(unix.Stdin), Events: unix.POLLIN}}
	dirty, confirm := true, false
	for {
		select {
		case <-stop:
			return nil
		default:
		}
		now := time.Now()
		if !now.Before(next) {
			if c != nil {
				c.refresh()
			} else {
				m.tickDemo(now)
			}
			next = now.Add(time.Second)
			dirty = true
		}
		if c != nil {
			c.syncPage(m, now)
			if m.limits.support.coverage {
				c.syncLimits(m, now)
				v := &m.limits
				if v.validFor > 0 && v.sampled != limitsExpired && !now.Before(v.sampled.Add(v.validFor)) {
					limitsExpired = v.sampled
					dirty = true
				}
			}
			m.temporary.sync(c, now)
			select {
			case v := <-c.results:
				c.apply(m, v, now)
				dirty = true
			default:
			}
			if sampler.poll(m, now) {
				dirty = true
			}
		}
		nw, nh, err := size()
		if err != nil {
			return err
		}
		if nw != w || nh != h {
			w, h = nw, nh
			previous = nil
			dirty = true
			m.resetDecision()
		}
		if (m.card != nil || m.temporary.open) && !now.Before(countdown) {
			dirty = true
			countdown = now.Add(150 * time.Millisecond)
		}
		if dirty || m.protectionExpired(now) {
			m.expire(now)
			s, allowed := m.render(w, h, now)
			if buf := s.draw(previous, colors); buf != "" {
				if _, err = os.Stdout.WriteString(buf); err != nil {
					return err
				}
			}
			previous = s
			confirm = allowed && (m.choice != 0 || m.editor != nil || m.temporary.open)
			dirty = false
		}
		_, err = unix.Poll(fds, 40)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if fds[0].Revents&(unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0 {
			return nil
		}
		var n int
		if fds[0].Revents&unix.POLLIN != 0 {
			n, err = unix.Read(unix.Stdin, input[:])
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if err != nil || n == 0 {
				return err
			}
		}
		now = time.Now()
		for _, key := range keys.feed(input[:n], now) {
			if key == "quit" || !m.searching && (key == "q" || key == "Q") {
				return nil
			}
			if w < minWidth || h < minHeight {
				continue
			}
			if len(key) > 6 && key[:6] == "mouse:" {
				if !m.noMouse {
					m.mouse(previous, key[6:], now)
				}
				confirm, dirty = false, true
				continue
			}
			if (key == "r" || key == "R") && c != nil && !m.searching && m.editor == nil {
				c.refresh()
			}
			if q := m.key(key, now, confirm); q != nil {
				if c == nil {
					switch q.request.Operation {
					case "decision-preview":
						m.demoPreview(q, now)
					case "decide":
						m.demoAnswer()
					default:
						m.demoEdit(q.request, now)
					}
				} else {
					c.dispatch(q.request, q)
				}
			}
			// A choice must have been drawn before Enter can act on it.
			confirm = false
			dirty = true
		}
	}
}
