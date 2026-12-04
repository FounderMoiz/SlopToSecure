# Benchmark: an AI-generated app with hidden bugs

This project is written the way AI coding tools typically write apps: it works, but it hides
security bugs. It is **intentionally insecure** and the keys in it are fake. `EXPECTED.json`
lists every planted bug (what the scanner must find) and the safe code that must NOT be flagged.
`cargo test benchmark -- --nocapture` in `backend/` prints the detection rate.

Two keys in `.env.production` are placeholders that the benchmark test replaces in memory, so the
repository never contains strings that look like live credentials.
