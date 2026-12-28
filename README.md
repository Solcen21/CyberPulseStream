# CyberPulse Stream

Open index.html in a modern browser or serve the static files together over HTTPS. Windows users can also run run_stream.bat from the extracted folder. No build step, API key or separate Stream worker is needed. The original worker.js is retained in the repository for legacy installations only.

## Wall display

Use full screen for continuous scrolling. Pause stops motion while the feeds continue to refresh every ten minutes. Reduced-motion users start paused. Choose a count to filter the feed. Critical is a subset of CVEs with CVSS scores of 9 or higher. Select a CVE or CISA entry to open its CyberPulse detail page.

The display uses the last 24 hours, expanding to 72 hours and then seven days only when the combined feed is empty. Counts use the same window, exclude rejected records and count shared links once, preferring the breach category. CISA KEV shows the four latest catalog additions independently of this window.

## Operations

Allow browser connections to https://cyberpulse.solcen21.workers.dev for /feeds, /board and /signals. The app reuses unchanged responses and immutable CVE pages in memory. It retains previous results on failed refreshes until reload. Cached means a failed request with previous data, unavailable means no prior response. A source warning indicates that individual publishers failed upstream. Stream flags feed timestamps over six hours old, or 72 hours for KEV. Times are UTC.

For static hosting, publish index.html, main.js, style.css, manifest.json and both PNG icons together. Revalidate HTML after release. Verify counts, category switching, pause/resume, CVE links and feed health. Keep the previous static bundle for rollback.
