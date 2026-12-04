/**
 * Imported first by every test file: what the tests assume of the process environment, so a file run on its own
 * behaves as under `npm test`.
 *
 * - `SENTROOK_SETUP_WINDOW=off`: a new install's first successful scan would otherwise start the setup window
 *   (setupWindow.ts) and let the owner's reviews through. The tests of the window turn it on themselves.
 */
process.env.SENTROOK_SETUP_WINDOW ??= "off";
