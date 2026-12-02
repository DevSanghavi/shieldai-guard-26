# ScamShield Preview Build

## Goal
Make ScamShield usable from the live preview while preserving its existing standalone frontend, Express API, and MongoDB models.

## Work
- Replace the blank home placeholder with a functional ScamShield scan workspace using the project's existing dark, green-accented visual direction.
- Support text, URL, and phone checks with a clear 0–100 risk score, matched warning reasons, and practical next steps.
- Keep the existing backend and static frontend files intact; be explicit that preview-only scans do not persist to MongoDB or require login.
- Verify the scan flow and preview layout, then confirm the current project builds.

## Technical notes
- Implement the preview experience in the existing TanStack Start home route and reuse existing styling where practical.
- Do not change the Node/Express API, MongoDB models, folder structure, or standalone frontend pages.
- The standalone backend remains available for local use with its existing environment and database requirements; it is not started by the Lovable preview.
