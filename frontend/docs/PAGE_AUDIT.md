# Frontend Page & Asset Audit (`docs/PAGE_AUDIT.md`)

## 1. File Inventory

- **HTML files (28):** `index.html`, `pages/access-denied.html`, `pages/admin.html`, `pages/alert-detail.html`, `pages/alerts.html`, `pages/analyse-file.html`, `pages/architecture.html`, `pages/capabilities.html`, `pages/compliance.html`, `pages/demo-scenarios.html`, `pages/forgot-password.html`, `pages/incident-response.html`, `pages/live-monitoring.html`, `pages/login.html`, `pages/ml-models.html`, `pages/models.html`, `pages/monitor-coverage.html`, `pages/monitor-settings.html`, `pages/not-found.html`, `pages/otp.html`, `pages/overview.html`, `pages/profile.html`, `pages/register.html`, `pages/reports.html`, `pages/request-demo.html`, `pages/reset-password.html`, `pages/sensor-fleet.html`, `pages/settings.html`
- **CSS files (11):** `css/animations.css`, `css/base.css`, `css/components.css`, `css/landing.css`, `css/layout.css`, `css/monitoring.css`, `css/pages.css`, `css/public-pages.css`, `css/responsive.css`, `css/tailwind.css`, `css/variables.css`
- **JS files (37):** `js/api.js`, `js/auth.js`, `js/charts.js`, `js/components.js`, `js/config.js`, `js/data-service.js`, `js/main.js`, `js/mock-data.js`, `js/pages/admin.js`, `js/pages/alert-detail.js`, `js/pages/alerts.js`, `js/pages/analyse-file.js`, `js/pages/architecture.js`, `js/pages/capabilities.js`, `js/pages/compliance.js`, `js/pages/demo-scenarios.js`, `js/pages/forgot-password.js`, `js/pages/incident-response.js`, `js/pages/landing.js`, `js/pages/live-monitoring.js`, `js/pages/login.js`, `js/pages/ml-models.js`, `js/pages/models.js`, `js/pages/monitor-coverage.js`, `js/pages/monitor-settings.js`, `js/pages/otp.js`, `js/pages/overview.js`, `js/pages/profile.js`, `js/pages/register.js`, `js/pages/reports.js`, `js/pages/request-demo.js`, `js/pages/reset-password.js`, `js/pages/sensor-fleet.js`, `js/pages/settings.js`, `js/public-shell.js`, `js/shell.js`, `js/spatial-backdrop.js`

## 2. Missing Pages (Linked from Navigation/Footer/Content, File Does Not Exist)

| Source File | Target |
|---|---|
| `index.html` | `about.html` |
| `index.html` | `privacy.html` |
| `index.html` | `walkthrough.html` |
| `index.html` | `walkthrough.html#future-enhancements` |
| `index.html` | `walkthrough.html#implementation-plan` |
| `index.html` | `walkthrough.html#objectives` |
| `index.html` | `walkthrough.html#problem-statement` |

## 3. Orphan Pages (No HTML Link or JS Reference Points to Them)

- `pages/not-found.html`

## 4. `README.md` & `docs/` Page References

| Document | Mentioned Page | Real File in `frontend/` |
|---|---|---|
| `README.md` | `access-denied.html` | `pages/access-denied.html` |
| `README.md` | `admin.html` | `pages/admin.html` |
| `README.md` | `alert-detail.html` | `pages/alert-detail.html` |
| `README.md` | `alerts.html` | `pages/alerts.html` |
| `README.md` | `analyse-file.html` | `pages/analyse-file.html` |
| `README.md` | `forgot-password.html` | `pages/forgot-password.html` |
| `README.md` | `incident-response.html` | `pages/incident-response.html` |
| `README.md` | `index.html` | `index.html` |
| `README.md` | `login.html` | `pages/login.html` |
| `README.md` | `models.html` | `pages/models.html` |
| `README.md` | `not-found.html` | `pages/not-found.html` |
| `README.md` | `otp.html` | `pages/otp.html` |
| `README.md` | `overview.html` | `pages/overview.html` |
| `README.md` | `profile.html` | `pages/profile.html` |
| `README.md` | `reports.html` | `pages/reports.html` |
| `README.md` | `reset-password.html` | `pages/reset-password.html` |
| `README.md` | `sensor-fleet.html` | `pages/sensor-fleet.html` |
| `README.md` | `settings.html` | `pages/settings.html` |
| `docs/TEST_CHECKLIST.md` | `access-denied.html` | `pages/access-denied.html` |
| `docs/TEST_CHECKLIST.md` | `admin.html` | `pages/admin.html` |
| `docs/TEST_CHECKLIST.md` | `alert-detail.html` | `pages/alert-detail.html` |
| `docs/TEST_CHECKLIST.md` | `alerts.html` | `pages/alerts.html` |
| `docs/TEST_CHECKLIST.md` | `analyse-file.html` | `pages/analyse-file.html` |
| `docs/TEST_CHECKLIST.md` | `forgot-password.html` | `pages/forgot-password.html` |
| `docs/TEST_CHECKLIST.md` | `frontend/pages/overview.html` | `pages/overview.html` |
| `docs/TEST_CHECKLIST.md` | `incident-response.html` | `pages/incident-response.html` |
| `docs/TEST_CHECKLIST.md` | `models.html` | `pages/models.html` |
| `docs/TEST_CHECKLIST.md` | `otp.html` | `pages/otp.html` |
| `docs/TEST_CHECKLIST.md` | `overview.html` | `pages/overview.html` |
| `docs/TEST_CHECKLIST.md` | `profile.html` | `pages/profile.html` |
| `docs/TEST_CHECKLIST.md` | `reports.html` | `pages/reports.html` |
| `docs/TEST_CHECKLIST.md` | `sensor-fleet.html` | `pages/sensor-fleet.html` |
| `docs/TEST_CHECKLIST.md` | `settings.html` | `pages/settings.html` |

## 5. Complete `href` and `src` Audit Across All HTML Files

| HTML File | Attr | Target | Status |
|---|---|---|---|
| `index.html` | `href` | `assets/icons/nids-logo.svg` | exists |
| `index.html` | `href` | `https://fonts.googleapis.com` | external (https) |
| `index.html` | `href` | `https://fonts.gstatic.com` | external (https) |
| `index.html` | `href` | `https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500;600&family=Inter:wght@400;500;600;700&display=swap` | external (https) |
| `index.html` | `href` | `#scene-01` | anchor only (#) |
| `index.html` | `href` | `#scene-01` | anchor only (#) |
| `index.html` | `href` | `about.html` | missing |
| `index.html` | `href` | `#contact` | anchor only (#) |
| `index.html` | `href` | `walkthrough.html#implementation-plan` | missing |
| `index.html` | `href` | `walkthrough.html` | missing |
| `index.html` | `href` | `#scene-01` | anchor only (#) |
| `index.html` | `href` | `about.html` | missing |
| `index.html` | `href` | `#contact` | anchor only (#) |
| `index.html` | `href` | `walkthrough.html#implementation-plan` | missing |
| `index.html` | `href` | `walkthrough.html` | missing |
| `index.html` | `href` | `walkthrough.html` | missing |
| `index.html` | `href` | `#scene-02` | anchor only (#) |
| `index.html` | `href` | `#scene-06` | anchor only (#) |
| `index.html` | `href` | `#scene-04` | anchor only (#) |
| `index.html` | `href` | `walkthrough.html` | missing |
| `index.html` | `href` | `#scene-01` | anchor only (#) |
| `index.html` | `href` | `#scene-02` | anchor only (#) |
| `index.html` | `href` | `#scene-06` | anchor only (#) |
| `index.html` | `href` | `#scene-05` | anchor only (#) |
| `index.html` | `href` | `walkthrough.html#problem-statement` | missing |
| `index.html` | `href` | `walkthrough.html#objectives` | missing |
| `index.html` | `href` | `walkthrough.html#implementation-plan` | missing |
| `index.html` | `href` | `walkthrough.html#future-enhancements` | missing |
| `index.html` | `href` | `about.html` | missing |
| `index.html` | `href` | `privacy.html` | missing |
| `index.html` | `href` | `pages/forgot-password.html` | exists |
| `pages/access-denied.html` | `href` | `../css/tailwind.css` | exists |
| `pages/access-denied.html` | `href` | `../css/variables.css` | exists |
| `pages/access-denied.html` | `href` | `../css/base.css` | exists |
| `pages/access-denied.html` | `href` | `../css/layout.css` | exists |
| `pages/access-denied.html` | `href` | `../css/components.css` | exists |
| `pages/access-denied.html` | `href` | `../css/pages.css` | exists |
| `pages/access-denied.html` | `href` | `../css/responsive.css` | exists |
| `pages/access-denied.html` | `src` | `../assets/icons/nids-logo.svg` | exists |
| `pages/access-denied.html` | `href` | `overview.html` | exists |
| `pages/access-denied.html` | `href` | `alerts.html` | exists |
| `pages/access-denied.html` | `href` | `incident-response.html` | exists |
| `pages/access-denied.html` | `href` | `analyse-file.html` | exists |
| `pages/access-denied.html` | `href` | `models.html` | exists |
| `pages/access-denied.html` | `href` | `sensor-fleet.html` | exists |
| `pages/access-denied.html` | `href` | `reports.html` | exists |
| `pages/access-denied.html` | `href` | `admin.html` | exists |
| `pages/access-denied.html` | `href` | `settings.html` | exists |
| `pages/access-denied.html` | `href` | `profile.html` | exists |
| `pages/access-denied.html` | `href` | `overview.html` | exists |
| `pages/access-denied.html` | `href` | `login.html` | exists |
| `pages/admin.html` | `href` | `../css/tailwind.css` | exists |
| `pages/admin.html` | `href` | `../css/variables.css` | exists |
| `pages/admin.html` | `href` | `../css/base.css` | exists |
| `pages/admin.html` | `href` | `../css/layout.css` | exists |
| `pages/admin.html` | `href` | `../css/components.css` | exists |
| `pages/admin.html` | `href` | `../css/pages.css` | exists |
| `pages/admin.html` | `href` | `../css/responsive.css` | exists |
| `pages/admin.html` | `src` | `../assets/icons/nids-logo.svg` | exists |
| `pages/admin.html` | `href` | `overview.html` | exists |
| `pages/admin.html` | `href` | `alerts.html` | exists |
| `pages/admin.html` | `href` | `incident-response.html` | exists |
| `pages/admin.html` | `href` | `analyse-file.html` | exists |
| `pages/admin.html` | `href` | `models.html` | exists |
| `pages/admin.html` | `href` | `sensor-fleet.html` | exists |
| `pages/admin.html` | `href` | `reports.html` | exists |
| `pages/admin.html` | `href` | `admin.html` | exists |
| `pages/admin.html` | `href` | `settings.html` | exists |
| `pages/admin.html` | `href` | `profile.html` | exists |
| `pages/alert-detail.html` | `href` | `../css/tailwind.css` | exists |
| `pages/alert-detail.html` | `href` | `../css/variables.css` | exists |
| `pages/alert-detail.html` | `href` | `../css/base.css` | exists |
| `pages/alert-detail.html` | `href` | `../css/layout.css` | exists |
| `pages/alert-detail.html` | `href` | `../css/components.css` | exists |
| `pages/alert-detail.html` | `href` | `../css/pages.css` | exists |
| `pages/alert-detail.html` | `href` | `../css/responsive.css` | exists |
| `pages/alert-detail.html` | `href` | `../css/monitoring.css` | exists |
| `pages/alert-detail.html` | `href` | `alerts.html` | exists |
| `pages/alert-detail.html` | `href` | `alerts.html` | exists |
| `pages/alert-detail.html` | `href` | `alerts.html` | exists |
| `pages/alerts.html` | `href` | `../css/tailwind.css` | exists |
| `pages/alerts.html` | `href` | `../css/variables.css` | exists |
| `pages/alerts.html` | `href` | `../css/base.css` | exists |
| `pages/alerts.html` | `href` | `../css/layout.css` | exists |
| `pages/alerts.html` | `href` | `../css/components.css` | exists |
| `pages/alerts.html` | `href` | `../css/pages.css` | exists |
| `pages/alerts.html` | `href` | `../css/responsive.css` | exists |
| `pages/alerts.html` | `href` | `../css/monitoring.css` | exists |
| `pages/analyse-file.html` | `href` | `../css/tailwind.css` | exists |
| `pages/analyse-file.html` | `href` | `../css/variables.css` | exists |
| `pages/analyse-file.html` | `href` | `../css/base.css` | exists |
| `pages/analyse-file.html` | `href` | `../css/layout.css` | exists |
| `pages/analyse-file.html` | `href` | `../css/components.css` | exists |
| `pages/analyse-file.html` | `href` | `../css/pages.css` | exists |
| `pages/analyse-file.html` | `href` | `../css/responsive.css` | exists |
| `pages/analyse-file.html` | `src` | `../assets/icons/nids-logo.svg` | exists |
| `pages/analyse-file.html` | `href` | `overview.html` | exists |
| `pages/analyse-file.html` | `href` | `alerts.html` | exists |
| `pages/analyse-file.html` | `href` | `incident-response.html` | exists |
| `pages/analyse-file.html` | `href` | `analyse-file.html` | exists |
| `pages/analyse-file.html` | `href` | `models.html` | exists |
| `pages/analyse-file.html` | `href` | `sensor-fleet.html` | exists |
| `pages/analyse-file.html` | `href` | `reports.html` | exists |
| `pages/analyse-file.html` | `href` | `admin.html` | exists |
| `pages/analyse-file.html` | `href` | `settings.html` | exists |
| `pages/analyse-file.html` | `href` | `profile.html` | exists |
| `pages/analyse-file.html` | `href` | `#download-sample` | anchor only (#) |
| `pages/architecture.html` | `href` | `../assets/icons/nids-logo.svg` | exists |
| `pages/architecture.html` | `href` | `../css/tailwind.css` | exists |
| `pages/architecture.html` | `href` | `../css/variables.css` | exists |
| `pages/architecture.html` | `href` | `../css/base.css` | exists |
| `pages/architecture.html` | `href` | `../css/components.css` | exists |
| `pages/architecture.html` | `href` | `../css/animations.css` | exists |
| `pages/architecture.html` | `href` | `../css/public-pages.css` | exists |
| `pages/architecture.html` | `href` | `compliance.html` | exists |
| `pages/capabilities.html` | `href` | `../assets/icons/nids-logo.svg` | exists |
| `pages/capabilities.html` | `href` | `../css/tailwind.css` | exists |
| `pages/capabilities.html` | `href` | `../css/variables.css` | exists |
| `pages/capabilities.html` | `href` | `../css/base.css` | exists |
| `pages/capabilities.html` | `href` | `../css/components.css` | exists |
| `pages/capabilities.html` | `href` | `../css/animations.css` | exists |
| `pages/capabilities.html` | `href` | `../css/public-pages.css` | exists |
| `pages/capabilities.html` | `href` | `register.html` | exists |
| `pages/capabilities.html` | `href` | `login.html` | exists |
| `pages/capabilities.html` | `href` | `architecture.html` | exists |
| `pages/capabilities.html` | `href` | `architecture.html` | exists |
| `pages/compliance.html` | `href` | `../assets/icons/nids-logo.svg` | exists |
| `pages/compliance.html` | `href` | `../css/tailwind.css` | exists |
| `pages/compliance.html` | `href` | `../css/variables.css` | exists |
| `pages/compliance.html` | `href` | `../css/base.css` | exists |
| `pages/compliance.html` | `href` | `../css/components.css` | exists |
| `pages/compliance.html` | `href` | `../css/animations.css` | exists |
| `pages/compliance.html` | `href` | `../css/public-pages.css` | exists |
| `pages/compliance.html` | `href` | `ml-models.html` | exists |
| `pages/demo-scenarios.html` | `href` | `../css/tailwind.css` | exists |
| `pages/demo-scenarios.html` | `href` | `../css/variables.css` | exists |
| `pages/demo-scenarios.html` | `href` | `../css/base.css` | exists |
| `pages/demo-scenarios.html` | `href` | `../css/layout.css` | exists |
| `pages/demo-scenarios.html` | `href` | `../css/components.css` | exists |
| `pages/demo-scenarios.html` | `href` | `../css/pages.css` | exists |
| `pages/demo-scenarios.html` | `href` | `../css/responsive.css` | exists |
| `pages/demo-scenarios.html` | `href` | `../css/monitoring.css` | exists |
| `pages/demo-scenarios.html` | `href` | `live-monitoring.html` | exists |
| `pages/forgot-password.html` | `href` | `../css/tailwind.css` | exists |
| `pages/forgot-password.html` | `href` | `../css/variables.css` | exists |
| `pages/forgot-password.html` | `href` | `../css/base.css` | exists |
| `pages/forgot-password.html` | `href` | `../css/layout.css` | exists |
| `pages/forgot-password.html` | `href` | `../css/components.css` | exists |
| `pages/forgot-password.html` | `href` | `../css/pages.css` | exists |
| `pages/forgot-password.html` | `href` | `../css/responsive.css` | exists |
| `pages/forgot-password.html` | `href` | `../index.html` | exists |
| `pages/forgot-password.html` | `href` | `reset-password.html` | exists |
| `pages/forgot-password.html` | `href` | `login.html` | exists |
| `pages/forgot-password.html` | `href` | `../index.html` | exists |
| `pages/incident-response.html` | `href` | `../css/tailwind.css` | exists |
| `pages/incident-response.html` | `href` | `../css/variables.css` | exists |
| `pages/incident-response.html` | `href` | `../css/base.css` | exists |
| `pages/incident-response.html` | `href` | `../css/layout.css` | exists |
| `pages/incident-response.html` | `href` | `../css/components.css` | exists |
| `pages/incident-response.html` | `href` | `../css/pages.css` | exists |
| `pages/incident-response.html` | `href` | `../css/responsive.css` | exists |
| `pages/incident-response.html` | `src` | `../assets/icons/nids-logo.svg` | exists |
| `pages/incident-response.html` | `href` | `overview.html` | exists |
| `pages/incident-response.html` | `href` | `alerts.html` | exists |
| `pages/incident-response.html` | `href` | `incident-response.html` | exists |
| `pages/incident-response.html` | `href` | `analyse-file.html` | exists |
| `pages/incident-response.html` | `href` | `models.html` | exists |
| `pages/incident-response.html` | `href` | `sensor-fleet.html` | exists |
| `pages/incident-response.html` | `href` | `reports.html` | exists |
| `pages/incident-response.html` | `href` | `admin.html` | exists |
| `pages/incident-response.html` | `href` | `settings.html` | exists |
| `pages/incident-response.html` | `href` | `profile.html` | exists |
| `pages/live-monitoring.html` | `href` | `../css/tailwind.css` | exists |
| `pages/live-monitoring.html` | `href` | `../css/variables.css` | exists |
| `pages/live-monitoring.html` | `href` | `../css/base.css` | exists |
| `pages/live-monitoring.html` | `href` | `../css/layout.css` | exists |
| `pages/live-monitoring.html` | `href` | `../css/components.css` | exists |
| `pages/live-monitoring.html` | `href` | `../css/pages.css` | exists |
| `pages/live-monitoring.html` | `href` | `../css/responsive.css` | exists |
| `pages/live-monitoring.html` | `href` | `../css/monitoring.css` | exists |
| `pages/live-monitoring.html` | `href` | `monitor-settings.html` | exists |
| `pages/live-monitoring.html` | `href` | `alerts.html` | exists |
| `pages/login.html` | `href` | `../css/tailwind.css` | exists |
| `pages/login.html` | `href` | `../css/variables.css` | exists |
| `pages/login.html` | `href` | `../css/base.css` | exists |
| `pages/login.html` | `href` | `../css/layout.css` | exists |
| `pages/login.html` | `href` | `../css/components.css` | exists |
| `pages/login.html` | `href` | `../css/pages.css` | exists |
| `pages/login.html` | `href` | `../css/responsive.css` | exists |
| `pages/login.html` | `href` | `../index.html` | exists |
| `pages/login.html` | `href` | `register.html` | exists |
| `pages/login.html` | `href` | `forgot-password.html` | exists |
| `pages/login.html` | `href` | `../index.html` | exists |
| `pages/ml-models.html` | `href` | `../assets/icons/nids-logo.svg` | exists |
| `pages/ml-models.html` | `href` | `../css/tailwind.css` | exists |
| `pages/ml-models.html` | `href` | `../css/variables.css` | exists |
| `pages/ml-models.html` | `href` | `../css/base.css` | exists |
| `pages/ml-models.html` | `href` | `../css/components.css` | exists |
| `pages/ml-models.html` | `href` | `../css/animations.css` | exists |
| `pages/ml-models.html` | `href` | `../css/public-pages.css` | exists |
| `pages/ml-models.html` | `href` | `login.html` | exists |
| `pages/ml-models.html` | `href` | `register.html` | exists |
| `pages/ml-models.html` | `href` | `login.html` | exists |
| `pages/models.html` | `href` | `../css/tailwind.css` | exists |
| `pages/models.html` | `href` | `../css/variables.css` | exists |
| `pages/models.html` | `href` | `../css/base.css` | exists |
| `pages/models.html` | `href` | `../css/layout.css` | exists |
| `pages/models.html` | `href` | `../css/components.css` | exists |
| `pages/models.html` | `href` | `../css/pages.css` | exists |
| `pages/models.html` | `href` | `../css/responsive.css` | exists |
| `pages/models.html` | `src` | `../assets/icons/nids-logo.svg` | exists |
| `pages/models.html` | `href` | `overview.html` | exists |
| `pages/models.html` | `href` | `alerts.html` | exists |
| `pages/models.html` | `href` | `incident-response.html` | exists |
| `pages/models.html` | `href` | `analyse-file.html` | exists |
| `pages/models.html` | `href` | `models.html` | exists |
| `pages/models.html` | `href` | `sensor-fleet.html` | exists |
| `pages/models.html` | `href` | `reports.html` | exists |
| `pages/models.html` | `href` | `admin.html` | exists |
| `pages/models.html` | `href` | `settings.html` | exists |
| `pages/models.html` | `href` | `profile.html` | exists |
| `pages/monitor-coverage.html` | `href` | `../css/tailwind.css` | exists |
| `pages/monitor-coverage.html` | `href` | `../css/variables.css` | exists |
| `pages/monitor-coverage.html` | `href` | `../css/base.css` | exists |
| `pages/monitor-coverage.html` | `href` | `../css/layout.css` | exists |
| `pages/monitor-coverage.html` | `href` | `../css/components.css` | exists |
| `pages/monitor-coverage.html` | `href` | `../css/pages.css` | exists |
| `pages/monitor-coverage.html` | `href` | `../css/responsive.css` | exists |
| `pages/monitor-coverage.html` | `href` | `../css/monitoring.css` | exists |
| `pages/monitor-settings.html` | `href` | `../css/tailwind.css` | exists |
| `pages/monitor-settings.html` | `href` | `../css/variables.css` | exists |
| `pages/monitor-settings.html` | `href` | `../css/base.css` | exists |
| `pages/monitor-settings.html` | `href` | `../css/layout.css` | exists |
| `pages/monitor-settings.html` | `href` | `../css/components.css` | exists |
| `pages/monitor-settings.html` | `href` | `../css/pages.css` | exists |
| `pages/monitor-settings.html` | `href` | `../css/responsive.css` | exists |
| `pages/monitor-settings.html` | `href` | `../css/monitoring.css` | exists |
| `pages/monitor-settings.html` | `href` | `live-monitoring.html` | exists |
| `pages/not-found.html` | `href` | `../css/tailwind.css` | exists |
| `pages/not-found.html` | `href` | `../css/variables.css` | exists |
| `pages/not-found.html` | `href` | `../css/base.css` | exists |
| `pages/not-found.html` | `href` | `../css/layout.css` | exists |
| `pages/not-found.html` | `href` | `../css/components.css` | exists |
| `pages/not-found.html` | `href` | `../css/pages.css` | exists |
| `pages/not-found.html` | `href` | `../css/responsive.css` | exists |
| `pages/not-found.html` | `src` | `../assets/icons/nids-logo.svg` | exists |
| `pages/not-found.html` | `href` | `overview.html` | exists |
| `pages/not-found.html` | `href` | `alerts.html` | exists |
| `pages/not-found.html` | `href` | `incident-response.html` | exists |
| `pages/not-found.html` | `href` | `analyse-file.html` | exists |
| `pages/not-found.html` | `href` | `models.html` | exists |
| `pages/not-found.html` | `href` | `sensor-fleet.html` | exists |
| `pages/not-found.html` | `href` | `reports.html` | exists |
| `pages/not-found.html` | `href` | `admin.html` | exists |
| `pages/not-found.html` | `href` | `settings.html` | exists |
| `pages/not-found.html` | `href` | `profile.html` | exists |
| `pages/not-found.html` | `href` | `overview.html` | exists |
| `pages/otp.html` | `href` | `../css/tailwind.css` | exists |
| `pages/otp.html` | `href` | `../css/variables.css` | exists |
| `pages/otp.html` | `href` | `../css/base.css` | exists |
| `pages/otp.html` | `href` | `../css/layout.css` | exists |
| `pages/otp.html` | `href` | `../css/components.css` | exists |
| `pages/otp.html` | `href` | `../css/pages.css` | exists |
| `pages/otp.html` | `href` | `../css/responsive.css` | exists |
| `pages/otp.html` | `href` | `../index.html` | exists |
| `pages/otp.html` | `href` | `login.html` | exists |
| `pages/otp.html` | `href` | `../index.html` | exists |
| `pages/overview.html` | `href` | `../css/tailwind.css` | exists |
| `pages/overview.html` | `href` | `../css/variables.css` | exists |
| `pages/overview.html` | `href` | `../css/base.css` | exists |
| `pages/overview.html` | `href` | `../css/layout.css` | exists |
| `pages/overview.html` | `href` | `../css/components.css` | exists |
| `pages/overview.html` | `href` | `../css/pages.css` | exists |
| `pages/overview.html` | `href` | `../css/responsive.css` | exists |
| `pages/overview.html` | `href` | `../css/monitoring.css` | exists |
| `pages/overview.html` | `src` | `../assets/icons/nids-logo.svg` | exists |
| `pages/overview.html` | `href` | `overview.html` | exists |
| `pages/overview.html` | `href` | `alerts.html` | exists |
| `pages/overview.html` | `href` | `incident-response.html` | exists |
| `pages/overview.html` | `href` | `analyse-file.html` | exists |
| `pages/overview.html` | `href` | `models.html` | exists |
| `pages/overview.html` | `href` | `sensor-fleet.html` | exists |
| `pages/overview.html` | `href` | `reports.html` | exists |
| `pages/overview.html` | `href` | `admin.html` | exists |
| `pages/overview.html` | `href` | `settings.html` | exists |
| `pages/overview.html` | `href` | `profile.html` | exists |
| `pages/overview.html` | `href` | `live-monitoring.html` | exists |
| `pages/overview.html` | `href` | `admin.html` | exists |
| `pages/overview.html` | `href` | `alerts.html` | exists |
| `pages/profile.html` | `href` | `../css/tailwind.css` | exists |
| `pages/profile.html` | `href` | `../css/variables.css` | exists |
| `pages/profile.html` | `href` | `../css/base.css` | exists |
| `pages/profile.html` | `href` | `../css/layout.css` | exists |
| `pages/profile.html` | `href` | `../css/components.css` | exists |
| `pages/profile.html` | `href` | `../css/pages.css` | exists |
| `pages/profile.html` | `href` | `../css/responsive.css` | exists |
| `pages/profile.html` | `src` | `../assets/icons/nids-logo.svg` | exists |
| `pages/profile.html` | `href` | `overview.html` | exists |
| `pages/profile.html` | `href` | `alerts.html` | exists |
| `pages/profile.html` | `href` | `incident-response.html` | exists |
| `pages/profile.html` | `href` | `analyse-file.html` | exists |
| `pages/profile.html` | `href` | `models.html` | exists |
| `pages/profile.html` | `href` | `sensor-fleet.html` | exists |
| `pages/profile.html` | `href` | `reports.html` | exists |
| `pages/profile.html` | `href` | `admin.html` | exists |
| `pages/profile.html` | `href` | `settings.html` | exists |
| `pages/profile.html` | `href` | `profile.html` | exists |
| `pages/profile.html` | `href` | `#credentials` | anchor only (#) |
| `pages/profile.html` | `href` | `#mfa` | anchor only (#) |
| `pages/profile.html` | `href` | `#notifications` | anchor only (#) |
| `pages/profile.html` | `href` | `#preferences` | anchor only (#) |
| `pages/profile.html` | `href` | `#tokens` | anchor only (#) |
| `pages/register.html` | `href` | `../assets/icons/nids-logo.svg` | exists |
| `pages/register.html` | `href` | `../css/tailwind.css` | exists |
| `pages/register.html` | `href` | `../css/variables.css` | exists |
| `pages/register.html` | `href` | `../css/base.css` | exists |
| `pages/register.html` | `href` | `../css/components.css` | exists |
| `pages/register.html` | `href` | `../css/animations.css` | exists |
| `pages/register.html` | `href` | `../index.html` | exists |
| `pages/register.html` | `href` | `login.html` | exists |
| `pages/register.html` | `href` | `../index.html` | exists |
| `pages/reports.html` | `href` | `../css/tailwind.css` | exists |
| `pages/reports.html` | `href` | `../css/variables.css` | exists |
| `pages/reports.html` | `href` | `../css/base.css` | exists |
| `pages/reports.html` | `href` | `../css/layout.css` | exists |
| `pages/reports.html` | `href` | `../css/components.css` | exists |
| `pages/reports.html` | `href` | `../css/pages.css` | exists |
| `pages/reports.html` | `href` | `../css/responsive.css` | exists |
| `pages/reports.html` | `src` | `../assets/icons/nids-logo.svg` | exists |
| `pages/reports.html` | `href` | `overview.html` | exists |
| `pages/reports.html` | `href` | `alerts.html` | exists |
| `pages/reports.html` | `href` | `incident-response.html` | exists |
| `pages/reports.html` | `href` | `analyse-file.html` | exists |
| `pages/reports.html` | `href` | `models.html` | exists |
| `pages/reports.html` | `href` | `sensor-fleet.html` | exists |
| `pages/reports.html` | `href` | `reports.html` | exists |
| `pages/reports.html` | `href` | `admin.html` | exists |
| `pages/reports.html` | `href` | `settings.html` | exists |
| `pages/reports.html` | `href` | `profile.html` | exists |
| `pages/request-demo.html` | `href` | `../assets/icons/nids-logo.svg` | exists |
| `pages/request-demo.html` | `href` | `../css/tailwind.css` | exists |
| `pages/request-demo.html` | `href` | `../css/variables.css` | exists |
| `pages/request-demo.html` | `href` | `../css/base.css` | exists |
| `pages/request-demo.html` | `href` | `../css/components.css` | exists |
| `pages/request-demo.html` | `href` | `../css/animations.css` | exists |
| `pages/request-demo.html` | `href` | `../css/public-pages.css` | exists |
| `pages/request-demo.html` | `href` | `register.html` | exists |
| `pages/request-demo.html` | `href` | `login.html` | exists |
| `pages/reset-password.html` | `href` | `../css/tailwind.css` | exists |
| `pages/reset-password.html` | `href` | `../css/variables.css` | exists |
| `pages/reset-password.html` | `href` | `../css/base.css` | exists |
| `pages/reset-password.html` | `href` | `../css/layout.css` | exists |
| `pages/reset-password.html` | `href` | `../css/components.css` | exists |
| `pages/reset-password.html` | `href` | `../css/pages.css` | exists |
| `pages/reset-password.html` | `href` | `../css/responsive.css` | exists |
| `pages/reset-password.html` | `href` | `../index.html` | exists |
| `pages/reset-password.html` | `href` | `forgot-password.html` | exists |
| `pages/reset-password.html` | `href` | `login.html` | exists |
| `pages/reset-password.html` | `href` | `../index.html` | exists |
| `pages/sensor-fleet.html` | `href` | `../css/tailwind.css` | exists |
| `pages/sensor-fleet.html` | `href` | `../css/variables.css` | exists |
| `pages/sensor-fleet.html` | `href` | `../css/base.css` | exists |
| `pages/sensor-fleet.html` | `href` | `../css/layout.css` | exists |
| `pages/sensor-fleet.html` | `href` | `../css/components.css` | exists |
| `pages/sensor-fleet.html` | `href` | `../css/pages.css` | exists |
| `pages/sensor-fleet.html` | `href` | `../css/responsive.css` | exists |
| `pages/sensor-fleet.html` | `src` | `../assets/icons/nids-logo.svg` | exists |
| `pages/sensor-fleet.html` | `href` | `overview.html` | exists |
| `pages/sensor-fleet.html` | `href` | `alerts.html` | exists |
| `pages/sensor-fleet.html` | `href` | `incident-response.html` | exists |
| `pages/sensor-fleet.html` | `href` | `analyse-file.html` | exists |
| `pages/sensor-fleet.html` | `href` | `models.html` | exists |
| `pages/sensor-fleet.html` | `href` | `sensor-fleet.html` | exists |
| `pages/sensor-fleet.html` | `href` | `reports.html` | exists |
| `pages/sensor-fleet.html` | `href` | `admin.html` | exists |
| `pages/sensor-fleet.html` | `href` | `settings.html` | exists |
| `pages/sensor-fleet.html` | `href` | `profile.html` | exists |
| `pages/settings.html` | `href` | `../css/tailwind.css` | exists |
| `pages/settings.html` | `href` | `../css/variables.css` | exists |
| `pages/settings.html` | `href` | `../css/base.css` | exists |
| `pages/settings.html` | `href` | `../css/layout.css` | exists |
| `pages/settings.html` | `href` | `../css/components.css` | exists |
| `pages/settings.html` | `href` | `../css/pages.css` | exists |
| `pages/settings.html` | `href` | `../css/responsive.css` | exists |
| `pages/settings.html` | `src` | `../assets/icons/nids-logo.svg` | exists |
| `pages/settings.html` | `href` | `overview.html` | exists |
| `pages/settings.html` | `href` | `alerts.html` | exists |
| `pages/settings.html` | `href` | `incident-response.html` | exists |
| `pages/settings.html` | `href` | `analyse-file.html` | exists |
| `pages/settings.html` | `href` | `models.html` | exists |
| `pages/settings.html` | `href` | `sensor-fleet.html` | exists |
| `pages/settings.html` | `href` | `reports.html` | exists |
| `pages/settings.html` | `href` | `admin.html` | exists |
| `pages/settings.html` | `href` | `settings.html` | exists |
| `pages/settings.html` | `href` | `profile.html` | exists |
| `pages/settings.html` | `href` | `#section-ingestion` | anchor only (#) |
| `pages/settings.html` | `href` | `#section-detection` | anchor only (#) |
| `pages/settings.html` | `href` | `#section-inference` | anchor only (#) |
| `pages/settings.html` | `href` | `#section-storage` | anchor only (#) |
| `pages/settings.html` | `href` | `#section-integrations` | anchor only (#) |
| `pages/settings.html` | `href` | `#section-api` | anchor only (#) |

## 6. Orphan & Unused Page Report (Step 8 — Do Not Delete)

| File | Linked From | Status | Recommendation |
|---|---|---|---|
| `index.html` | Entry point (linked from all public/auth pages) | in use | keep |
| `pages/access-denied.html` | `js/auth.js` | in use | keep |
| `pages/admin.html` | `js/shell.js`, `pages/access-denied.html`, `pages/admin.html`, `pages/analyse-file.html` (+8 more) | in use | keep |
| `pages/alert-detail.html` | `js/pages/analyse-file.js` | in use | keep |
| `pages/alerts.html` | `js/pages/demo-scenarios.js`, `js/shell.js`, `pages/access-denied.html`, `pages/admin.html` (+11 more) | in use | keep |
| `pages/analyse-file.html` | `js/shell.js`, `pages/access-denied.html`, `pages/admin.html`, `pages/analyse-file.html` (+8 more) | in use | keep |
| `pages/architecture.html` | `js/public-shell.js`, `pages/capabilities.html` | in use | keep |
| `pages/capabilities.html` | `js/public-shell.js` | in use | keep |
| `pages/compliance.html` | `js/public-shell.js`, `pages/architecture.html` | in use | keep |
| `pages/demo-scenarios.html` | `js/shell.js` | in use | keep |
| `pages/forgot-password.html` | `index.html`, `js/public-shell.js`, `pages/login.html`, `pages/reset-password.html` | in use | keep |
| `pages/incident-response.html` | `js/shell.js`, `pages/access-denied.html`, `pages/admin.html`, `pages/analyse-file.html` (+8 more) | in use | keep |
| `pages/live-monitoring.html` | `js/shell.js`, `pages/demo-scenarios.html`, `pages/monitor-settings.html`, `pages/overview.html` | in use | keep |
| `pages/login.html` | `js/auth.js`, `js/main.js`, `js/pages/landing.js`, `js/pages/otp.js` (+11 more) | in use | keep |
| `pages/ml-models.html` | `js/public-shell.js`, `pages/compliance.html` | in use | keep |
| `pages/models.html` | `js/shell.js`, `pages/access-denied.html`, `pages/admin.html`, `pages/analyse-file.html` (+8 more) | in use | keep |
| `pages/monitor-coverage.html` | `js/pages/demo-scenarios.js`, `js/shell.js` | in use | keep |
| `pages/monitor-settings.html` | `js/shell.js`, `pages/live-monitoring.html` | in use | keep |
| `pages/not-found.html` | — | orphan | keep (404 fallback / error page) |
| `pages/otp.html` | `js/pages/landing.js`, `js/pages/login.js` | in use | keep |
| `pages/overview.html` | `js/auth.js`, `js/pages/landing.js`, `js/pages/otp.js`, `js/public-shell.js` (+12 more) | in use | keep |
| `pages/profile.html` | `js/shell.js`, `pages/access-denied.html`, `pages/admin.html`, `pages/analyse-file.html` (+8 more) | in use | keep |
| `pages/register.html` | `js/public-shell.js`, `pages/capabilities.html`, `pages/login.html`, `pages/ml-models.html` (+1 more) | in use | keep |
| `pages/reports.html` | `js/shell.js`, `pages/access-denied.html`, `pages/admin.html`, `pages/analyse-file.html` (+8 more) | in use | keep |
| `pages/request-demo.html` | `js/public-shell.js` | in use | keep |
| `pages/reset-password.html` | `pages/forgot-password.html` | in use | keep |
| `pages/sensor-fleet.html` | `js/shell.js`, `pages/access-denied.html`, `pages/admin.html`, `pages/analyse-file.html` (+8 more) | in use | keep |
| `pages/settings.html` | `js/shell.js`, `pages/access-denied.html`, `pages/admin.html`, `pages/analyse-file.html` (+8 more) | in use | keep |

---

## 7. Step 2 — Landing Page (`index.html`) Verification (1440×900)

| Check | Result | Notes |
|---|---|---|
| 1. No console errors / failed requests | PASS | `console=[]`, `fails=[]` |
| 2. 3D canvas fills viewport & animates (2s+) | PASS | `1440 × 900` |
| 3. Intro dome plays once, skippable, no replay on reload | PASS | `sessionStorage['nids-intro-seen']` |
| 4. Top bar brand, 5 links, 1 Sign In button, `#contact` | PASS | `Home`, `About us`, `Contact us`, `How it works`, `Project walkthrough` |
| 5. Sign In validation, OTP checkbox toggle, Escape close | PASS | Empty fields show validation; OTP box toggles; Escape closes |
| 6. Hero card only button is `Project walkthrough` | PASS | `['Project walkthrough']` |
| 7. Chapter cards `scene-01`..`scene-06` uniform & left-aligned | PASS | `width=400px`, `padding=24px`, `left=84px` |
| 8. Scene-04 attack buttons (`DoS`, `Probe`, `R2L`, `Clear scenario`) | PASS | All 4 interactive buttons present |
| 9. Last page (`scene-07`) never shows server tooltip | PASS | `tooltip_visible=False` |
| 10. Alert console: no IP `...` truncation | PASS | 36 table cells checked |
| 11. Footer: no `Built with Python`, no `Roadmap`, `Privacy Policy` below `About us` | PASS | Verified |
| 12. No `sample`/`mock`/`demo`/`example`/`illustrative` in alert console | PASS | None found |
| 13. No `FERPA`, `ISO-27001`, `256-bit` anywhere | PASS | None found |

## 8. Step 4 — Responsiveness Audit (`index.html`)

| Width | Zoom | Overflow X | Canvas Size | Hero Width | Rail Hidden | Mobile Menu | Result |
|---|---|---|---|---|---|---|---|
| 1440px | 80% / 100% / 125% | No | 1152×720 / 1440×900 / 1800×1125 | 320 / 400 / 500 | No | No | PASS |
| 1280px | 80% / 100% / 125% | No | 1024×720 / 1280×900 / 1600×1125 | 320 / 400 / 500 | No | No | PASS |
| 1024px | 80% / 100% / 125% | No | 819×720 / 1024×900 / 1280×1125 | 320 / 400 / 500 | No | No | PASS |
| 768px | 80% / 100% / 125% | No | 614×720 / 768×900 / 960×1125 | 742 / 736 / 728 | Yes | Yes | PASS |
| 600px | 80% / 100% / 125% | No | 480×720 / 600×900 / 750×1125 | 574 / 568 / 560 | Yes | Yes | PASS |
| 390px | 80% / 100% / 125% | No | 312×675 / 390×844 / 488×1055 | 364 / 358 / 350 | Yes | Yes | PASS |

## 9. Step 7 — Cross-Page Playwright Verification

Tested `index.html`, `walkthrough.html`, `about.html`, and `privacy.html` at `1920×1080`, `1440×900`, `1366×768`, `768×1024`, `390×844`, and `360×800`: **24/24 PASS** (`0` console errors, `0` failed requests, `0` horizontal overflow, all anchors `#implementation-plan`, `#future-enhancements`, `#team`, `#contact` present, background canvas `pointer-events: none` on all content pages).

## 10. Unused, Duplicate & Orphan File Report (Do Not Delete)

| File path | File type | Usage status | Evidence | Recommendation |
|---|---|---|---|---|
| `frontend/pages/not-found.html` | HTML | POSSIBLY UNUSED (Orphan) | No HTML link or JS redirect points to it | Keep as 404 fallback page |
| `frontend/pages/register.html` + `js/pages/register.js` | HTML / JS | OBSOLETE | `POST /auth/register` was removed in backend auth hardening; linked only from `login.html` | Review for deletion or replace with "Contact Admin" notice |
| `frontend/pages/capabilities.html`, `architecture.html`, `compliance.html`, `ml-models.html`, `request-demo.html` | HTML | IN USE (legacy public pages) | Linked from `js/public-shell.js` / `pages/login.html`; superseded on landing page by `walkthrough.html`, `about.html`, `privacy.html` | Review with owner before deleting |
| `frontend/js/data-service.js`, `frontend/js/mock-data.js` | JS | POSSIBLY UNUSED / DUPLICATE | Legacy shims; `js/api.js` is the active data layer | Review for deletion after confirming no page imports them |
| `frontend/css/public-pages.css` | CSS | IN USE (legacy public pages) | Used by `pages/capabilities.html`, `architecture.html`, `compliance.html`, `ml-models.html`, `request-demo.html` | Keep while legacy public pages exist |
| `frontend/js/spatial-backdrop.js` | JS | POSSIBLY UNUSED | Superseded by `js/pages/landing.js` and `js/pages/background.js` | Review for deletion if no `pages/*.html` imports it |
