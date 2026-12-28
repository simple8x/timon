---
type: fixed
---
An anonymous free-only OpenCode launch now requires the ACP session to confirm its exact configured model before any prompt. An absent, refused, mismatched, or unconfirmed model refuses the session; a later model change relaunches on a fresh anonymous route before the next turn, and an unsolicited model drift fails the active turn. Free-only one-shots do not retry the catalogue default and keep their throwaway home until the child actually closes. A silent anonymous route is stopped after 120 seconds of silence (plus the existing cancellation grace); an unresponsive child is ended by the runner. A timeout is not proof of quota exhaustion. Legacy non-free ACP model fallback remains unchanged.
