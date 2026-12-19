#ifndef FLOWGATE_SHAPING_BINDING_LIMITS_H
#define FLOWGATE_SHAPING_BINDING_LIMITS_H

// Shared by the kernel map and its bounded health walk. The controller
// enforces this same admission limit before publishing a new cookie.
#define FG_MAX_BINDINGS 2048

#endif
