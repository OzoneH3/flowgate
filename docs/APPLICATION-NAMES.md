# Application names and icons

Use the executable path and user in Details to distinguish similar names.
Friendly names, icons and launch context are display metadata. They cannot
change a rule’s identity, Wine prefix, revision or permissions.

| Program | Where the display information comes from |
| --- | --- |
| Native Linux | A matching desktop entry, including a supported wrapper whose final executable can be resolved without running it |
| Flatpak | Deployment metadata and a matching desktop entry. Inactive rules require identity and revision evidence to associate an installed deployment. |
| Windows | Bounded executable resources such as FileDescription, ProductName and icons, when available |

Missing or ambiguous metadata can leave an executable filename or a
fallback icon. A package update can change the display association.
Neighboring binaries do not inherit a matching program’s permissions.

See [desktop names](../electron/src/flatpak-names.ts),
[icon lookup](../electron/src/icons.ts) and [shared Electron applications](ELECTRON-APPS.md).
