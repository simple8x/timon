# AIOS protected local backend launch (review-only)

The reserved `aios-fenced-<24 operation hex>` namespace is not an
ordinary agent route. A SQLite marker written in the same mission-row
transaction prevents renaming, deletion/reuse or reboot from removing the
protected identity. The normal route is unchanged for other agents.

The daemon requires the explicit root-owned profile named by
`TIMON_AIOS_PUBLIC_FENCE_PROFILE`, exact protected agent/workspace,
strict free OpenCode model `opencode/deepseek-v4.1-flash-free`,
native Landlock, and pinned root-owned native binary and Python shim.
The shim is placed inside the resource scope before the actual native
launcher. Unsafe loader environment or an altered outer wrapper is
denied. The native policy bytes are digest-bound by the daemon.

An independently enrolled AIOS receiver acquires one exact K/W reservation
and transfers two locked file descriptions into the native launcher. The
launcher validates private distinct-owner FDs and a sealed policy memfd,
sets CLOEXEC, denies namespace fallback or missing Unix-socket denial,
and checks the deadline immediately before exact executable exec. No lock,
policy FD or control environment reaches the provider. Failed/unknown
launches are never automatically retried by the receiver. This is a local
backend boundary, not proof of the external model's acceptance or cancel.

The source-only AIOS profile and trusted receiver are deliberately not
provided by this Timon package. Qualification requires the paired reviewed
AIOS build, root-owned immutable package and independent UID custody.
No deployment or paid provider is enabled by this feature.

On a disposable qualified Linux test runner only:

```sh
sudo python3 native/timon-fence/test-aios-local.py
```

This compiles the exact native source and tests real Landlock with distinct
nonroot UIDs, CLOEXEC, missing/wrong/expired authority, mutable policy and
namespace fallback. It executes a static harmless local test binary only,
not a model or external provider.
