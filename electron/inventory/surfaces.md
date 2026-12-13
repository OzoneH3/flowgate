# Desktop capture coverage

[Expected states](expected.json) define the fixture journeys. Use this map
to locate implementations when a label or control changes. Source code
alone cannot confirm that a state appeared on a particular desktop.

| Surface | Implementation |
| --- | --- |
| Main dashboard, menus and Activity | [Renderer](../src/renderer.ts), [workflows](../src/workflows.ts) and [connection analysis](../src/connection-analysis-view.ts) |
| Detached details and chart | [Pane renderer](../src/pane-renderer.ts) and [chart](../src/graph.ts) |
| Pending requests and popup | [Prompt card](../src/prompt-card.ts) and [decision results](../src/permission-results.ts) |
| Rule list, endpoint and zone dialogs | [Rule workflows](../src/workflows.ts), [endpoint editor](../src/endpoint-view.ts) and [migration](../src/zone-migration-view.ts) |
| Decision log | [Log view](../src/decision-log-view.ts) |
| Usage and history | [Live usage](../src/observed-usage-view.ts) and [durable history](../src/usage-history-view.ts) |
| Limits and priority | [Shaping controls](../src/upload-shaping-view.ts) |
| Protection, evaluation and diagnostics | [Protection](../src/protection-view.ts), [evaluation](../src/daemon-evaluation.ts) and [queue health](../src/queue-health.ts) |
| Tray, notifications and quit confirmation | [Background](../src/background.ts), [notifications](../src/notifications.ts) and [quit window](../src/quit.html) |

## What a capture establishes

Check document focus and native visibility in the recorded result. Keep
blocked or missing states visible in comparisons. A tray menu needs a
desktop host and accessible controls. Native Wayland can use notifications
when automatic popup placement is unavailable. The application launcher,
popup, notification and tray are separate checks.

The fixture uses a simulated API. It cannot establish real collector or
protection transitions, durable writes or packet delivery. A directly
focused control also leaves physical keyboard reachability untested.
