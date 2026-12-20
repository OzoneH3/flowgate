# Ownership and traffic settings

## Before the handoff

```
inet_diag + holders + optional Windows table
       -> Engine.ObserveResolved -> firewall evaluation -> verdict
             -> Manager.Offer (native nomination only)
Activity + saved firewall inventory -> traffic editor
separate socket census -> native proof or Wine ResolveFresh -> controller
```

The packet observer calls Offer **before** policy evaluation. No verdict is
available to share. A native single-holder observation nominates a cookie.
The controller checks that the socket still belongs to the expected executable.
A server and client holding one Wine descriptor cannot satisfy that native
predicate. Even a verified Windows table result took the separate census path.
Editors could consult saved rule metadata for Wine but had no independent
signal that a live Windows application key was suitable for settings.

## Proposed handoff and validation boundary

```
socket + holders + Windows table -> daemon attribution -> firewall only
                       |                  |
              Activity identity       one decision
              (settings key)         /            \
                      |        native hint      fresh established Wine TCP
                      |             |                 |
admin preferences -> manager -> controller proof or checked Wine lease
independent census ----^            |
                         route + generation + topology + class -> map
Activity counters -> accounting and display only
```

Only the daemon can mark the result of a fresh, complete outbound TCP
observation. A dispatch hint, cached opening, reported image, display fallback,
an M3 decision and client JSON cannot carry this authority. The observation
must match the exact socket, UID, namespace, flow, image revision, prefix,
broker generation, sole Windows owner and fingerprint. Consume once. Start
the five-second deadline **before** discovery, never at publication. Recheck
expiry, cookie, descriptor, route, current preferences and topology in the
normal controller path. An opening SYN cannot authorize a future established
socket. Independent discovery and each Wine renewal still need a fresh census.
Keep native socket lifetime distinct from renewable Windows ownership.

The settings identity is weaker. It selects a persisted account, kind, prefix
and executable key, with the current revision checked when selecting a live
target. No socket identity or authorization comes from a setting. A configured
priority only competes in directions with a parent budget. No UDP permission
establishes ongoing Windows handle ownership for a class.
