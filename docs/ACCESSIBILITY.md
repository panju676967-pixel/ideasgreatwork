# OFFERtrust WCAG 2.2 AA Accessibility Compliance Guide

OFFERtrust has been designed and engineered from the ground up to comply with the Web Content Accessibility Guidelines (WCAG) 2.2 Level AA standard. This document outlines how every criterion is addressed across the application architecture and provides instructions for verification testing.

---

## 1. Summary of WCAG 2.2 Criteria Addressed

| Criterion | Level | Architecture Implementation | Testing Method |
|---|---|---|---|
| **1.1.1 Non-text Content** | A | All functional icons paired with explanatory text or `aria-hidden="true"` with accompanying text; image buttons and avatars have descriptive labels. | Screen reader audit; inspect DOM for missing `alt` or unlabeled SVGs. |
| **1.3.1 Info and Relationships** | A | Semantic HTML5 landmarks (`<header>`, `<nav>`, `<main id="main">`, `<footer>`), hierarchical headings (`<h1>` through `<h4>`), `<label for="...">` strictly bound to input IDs, `<fieldset>` and `<legend>` for related checkbox/radio groups. | Navigate by landmarks (NVDA: `D`, VoiceOver: Rotor); inspect form control labels with accessibility tree. |
| **1.3.2 Meaningful Sequence** | A | Source DOM order matches the visual reading and tab order; responsive flex and grid layouts do not alter logical reading sequence. | Tab through DOM with CSS disabled to verify logical flow. |
| **1.3.5 Identify Input Purpose** | AA | Appropriate `autocomplete` tokens (`email`, `current-password`, `new-password`, `name`) present on all identity and authentication inputs. | Inspect input elements in Chrome DevTools Elements panel. |
| **1.4.1 Use of Color** | A | Offer verdicts never rely on color alone: icon plus explicit text is used everywhere (`✔ Likely Genuine`, `⚠ Needs Review`, `✖ Likely Fake`). Trust scores displayed both numerically (`95 / 100`) and visually via `<meter>`. | Test in grayscale mode (Chrome DevTools > Rendering > Emulate vision deficiencies: Achromatopsia). |
| **1.4.3 Contrast (Minimum)** | AA | The app has a single light theme (there is no dark mode). Ratios computed from the values in `app/static/css/app.css`: body text `#0e1b3d` is 16.90:1 on white and 14.86:1 on the page background `#e9f1fd`; muted text `#334155` is 10.35:1 on white and 9.10:1 on `#e9f1fd`; primary blue `#1f36b0` is 9.49:1 on white (and white text on it is 9.49:1); status text is 7.81:1 (success `#14532d` on `#d8f4e6`), 8.00:1 (warning `#7c2d12` on `#ffeacf`) and 6.64:1 (danger `#9f1239` on `#ffe3e7`). The focus colour `#2a43c4` is 7.78:1 on white and 6.84:1 on `#e9f1fd`. | Run Lighthouse Accessibility and axe-core contrast analyzers. |
| **1.4.4 Resize Text** | AA | All layout dimensions and typography are declared in relative `rem` units; pages can be zoomed to 200% without horizontal scrollbars, text clipping, or overlapping controls. | Zoom browser to 200% (`Ctrl` + `+`) across all screen widths. |
| **1.4.10 Reflow** | AA | Responsive layout reflows down to 320 CSS pixels with zero horizontal scrolling. Flex and grid containers wrap naturally. | Test in responsive design mode at 320x640 viewport width. |
| **1.4.11 Non-text Contrast** | AA | The focus indicator (`#2a43c4`, 7.78:1 on white), solid buttons (white on `#1f36b0`, 9.49:1), and resting borders of form controls (`#64748b` on `#ffffff`, 4.76:1) all exceed the 3:1 non-text contrast requirement; borders intensify to `#2a43c4` on focus. | Inspect interactive elements with color picker contrast analyzers. |
| **2.1.1 Keyboard** | A | 100% of functionality operable via keyboard. File drag-and-drop dropzone activates with `Enter` or `Space`, modal dialogs trap focus, tables and menus are fully focusable. | Disconnect mouse; complete offer upload, review, and consent workflows using only `Tab`, `Shift+Tab`, `Enter`, `Space`, and `Esc`. |
| **2.1.2 No Keyboard Trap** | A | Modal and slide-out panels allow instant dismissal with `Escape` or the close button, returning focus to the activating element. No infinite focus loops. | Open detail panel; press `Escape` or `Tab` to verify seamless navigation and exit. |
| **2.4.1 Bypass Blocks** | A | A visible "Skip to main content" link is the first focusable element on every page, jumping focus directly to `<main id="main">`. | Press `Tab` once upon initial page load; verify link appears and jumps to `<main>`. |
| **2.4.2 Page Titled** | A | Every page has a unique, descriptive `<title>` indicating the platform name, purpose, and page context (e.g., `Candidate Dashboard — OFFERtrust`). | Inspect `<title>` tag on all 8 application pages. |
| **2.4.3 Focus Order** | A | Logical tab order from top landmark to footer. When detail panels open, focus automatically moves to the panel header/close button; upon closing, focus restores to the trigger button. | Open and close panels; monitor `document.activeElement`. |
| **2.4.4 Link Purpose** | A | All hyperlinks clearly indicate their destination or purpose in text. | Inspect link text in screen reader links list. |
| **2.4.7 Focus Visible** | AA | Highly visible `3px solid var(--color-focus)` outline with `2px` offset on all `:focus-visible` elements. | Tab through all pages; observe continuous, unmistakable focus rings. |
| **2.5.3 Label in Name** | A | Visual button labels match their accessible names (`aria-label` incorporates or matches visible text). | Voice control / speech recognition audit. |
| **2.5.8 Target Size (Minimum)** | AA | All buttons, links, inputs, and touch targets have minimum dimensions of 44x44px. | Inspect computed sizes in DevTools (`min-height: 44px; min-width: 44px`). |
| **3.2.1 On Focus** | A | No context changes, page transitions, or form submissions occur merely upon receiving focus. | Tab through form inputs without triggering automatic actions. |
| **3.3.1 Error Identification** | A | Form validation errors identified in text and grouped in an accessible `<div role="alert">` summary at the top of the form. | Submit empty forms; verify error summary appears and receives focus. |
| **3.3.2 Labels or Instructions** | A | Every input element has a `<label>` bound via `for` and `id`, with contextual hints linked via `aria-describedby`. | Inspect form fields in accessibility tree. |
| **4.1.3 Status Messages** | AA | Dynamic background operations (file upload progress, AI analysis completion, grant revocation) announced via polite `<div id="status-announcer" class="sr-only" aria-live="polite">`. | Perform upload or revocation; listen for screen reader status announcement. |

---

## 2. Keyboard Navigation Walkthrough

To verify keyboard operability without a pointing device:

1. **Page Entry & Skip Link**:
   - Press `Tab` upon page load.
   - The skip link `"Skip to main content"` must appear in the top-left corner.
   - Press `Enter`: focus moves immediately to `<main id="main">`.
2. **Navigation Bar**:
   - Press `Tab` through brand and navigation links.
   - Active page is identified with `aria-current="page"`.
3. **Offer Upload (Candidate Dashboard)**:
   - Tab to the dropzone container (`#offer-dropzone`).
   - Notice the visible 3px outline.
   - Press `Enter` or `Space`: the native OS file picker dialog opens immediately.
4. **Slide-Out Details & Focus Restoration**:
   - Tab to the `"Details"` button on an offer row.
   - Press `Enter`: the slide-out panel opens, and focus automatically moves into the panel close button.
   - Tab through the signals and metadata. Focus remains trapped within the panel overlay.
   - Press `Escape`: the panel closes, and focus returns seamlessly to the `"Details"` button that opened it.
5. **Form Error Management**:
   - On the Registration or Report page, submit with empty required fields.
   - Focus is shifted to the error summary container (`role="alert"`), reading out the count and list of validation issues.

---

## 3. Screen Reader Testing Notes (NVDA / JAWS / VoiceOver)

- **Announcements**: Dynamic events (such as `"Uploading offer.txt. Please wait"`, `"Offer analyzed successfully"`, and `"Consent grant successfully revoked"`) are injected into the `#status-announcer` element, which triggers speech output via `aria-live="polite" aria-atomic="true"` without interrupting user speech.
- **Form Groups**: Radio buttons and checkboxes are grouped in `<fieldset>` with explicit `<legend>` elements so screen readers announce group context (e.g., `"Allowed Compensation & Employment Fields, Job Title / Role checkbox checked"`).
- **Verdicts**: Screen readers announce `"✔ Likely Genuine"`, `"⚠ Needs Review"`, and `"✖ Likely Fake"`, ensuring color vision deficiency users receive identical information.
- **Trust Score**: The `<meter>` element provides an explicit `aria-label="Trust Score: 95 out of 100"` so synthesized speech conveys exact numerical figures.
