# Changelog

All notable user-visible changes to Recoverage are recorded here.  The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [12.6.4] - 2026-12-29

### Changed

- The bundled Rebrew is 6.194.0 (was 6.193.0). After the next catalog run an ELF library has the name in its file, `libc.so.6` in place of `LIBC.SO`.
- The access keys at the foot of a Potato Mode page name the modifier of each browser: Alt, Alt+Shift in Firefox, Control+Option on a Mac. They all said Alt.
- An undocumented block is lighter on the map, 1.7:1 on the glass in place of 1.2:1, so it reads as a block. Potato Mode has the same color.
- A target or section without data and a map that is still loading draw no blocks. They showed a field of dark ones, and a block on the map stands for bytes that were counted.
- With a high contrast theme of the system, every block and every color of the key has an outline in the color of the text, on the background of the theme.

### Fixed

- In Safari the underline of a link runs through the spaces between its words. It had a 1 px gap at each. Potato Mode and the error pages have the fix too.
- The list of matches under the search field closes when the focus leaves the search. After Tab it stayed open over the map.
- The text of the source window has the color of the page's text. It was the browser's own black or white.
- Potato Mode keeps the colors and marks of the map with a high contrast theme of the system, and shows the keyboard focus on it. Every block was blank there.
- In headings letters no longer run into each other, as in "type" and "binary".

## [12.6.3] - 2026-12-28

### Changed

- The bundled Rebrew is 6.193.0 (was 6.192.0). After the next catalog run a section with a name longer than 8 bytes, such as `.eh_frame` of a MinGW program, has that name in place of `/4`.

## [12.6.2] - 2026-12-28

### Changed

- `DATA` and `THUNK` blocks have a color of their own on the map, blue and copper, and a filter in both views. They were dark like undocumented bytes, and a filter for them did not exist.
- The map key lists `LIBRARY`, `DATA`, `THUNK` and `PADDING` only for a section that has some. A verdict is listed with its 0.
- The bundled Rebrew is 6.192.0 (was 6.191.0).

### Fixed

- The map sits in the middle of its frame. The width that whole pixels leave over was all on the right.
- The filters of a second row start on the page's margin.
- On a phone the target list and Regenerate share a row, and the links under them start on the page's margin. On a wide screen the last link ends on it. A search field on a row of its own fills that row.
- With text at 200% on a phone the links wrap in place of running past the window, and the target list is wide enough for its name.
- On macOS a date and its time are joined by a comma there too; 12.6.1 still printed "Dec 20, 2026 at 4:30 PM".
- A `DATA` block in `.text`, such as a jump table, opens with the data inspector. It was disassembled, into instructions that are not there. Potato Mode showed the inspector already.
- A browser that asks for a missing source file, binary or target gets a page with a link to the dashboard. It was the raw JSON body, which other clients still get.
- Paper gets the C source of the open function alone. It was the whole file, five sheets for an 11-byte function. The frame of a panel that runs over two sheets closes on each.
- With text at 200% on a 320 px phone the filter `SIZE_MISMATCH` wraps before its count. It ran past the window.
- Potato Mode: the frame of the map ends on the page's margins, and selecting a block no longer moves the page by 2 px. The size of the section stands on the map only, not also at the end of the sentence above it. The list of access keys has commas, so no line ends in a loose dot.

## [12.6.1] - 2026-12-28

### Changed

- The README shows the mascot at 248 px, with a version for GitHub's dark page. It was 640 px tall on a white box. The map's states are described by their colors, and sentences that repeated a heading or the picture are gone. The settings stand in three tables, by the command that reads them. The README says that undocumented blocks never dim, that Potato Mode is the pages without JavaScript, and which command prints the size of the first page.
- The README names every host that gets a prebuilt `python-flirt` wheel, and the way to a source build that works: `--overrides`. It named `--no-binary`, which uv refuses for a dependency given by URL.
- The bundled Rebrew is 6.191.0 (was 6.190.0). A function has the size that `rebrew test` and `rebrew verify` compare. It had the one of the function list, which can run on into a switch table or the next function.
- The map key describes `NEAR` as "Same length, the bytes differ" and `STUB` as "Not implemented yet". Rebrew has used the two words that way since 6.186.0: a body of the original's length is `NEAR` however few of its bytes match.

### Fixed

- A date and its time are joined by a comma in every browser. Some, on macOS for example, wrote "Dec 20, 2026 at 4:30 PM", which Potato Mode does not.

## [12.6.0] - 2026-12-27

### Changed
- The mark is drawn for each size: 26 px beside the name, 24 px in Potato Mode, 32 px on the error pages and while the dashboard loads, and a detailed one on the share card. Its cells start and end on whole pixels. The error page scaled the tab icon to 28 px.
- Icons are redrawn on a 16-pixel grid with a tint and one solid detail (brand `69c06af`). The typefaces carry a line-height of their own, so text sits centered in its line.
- Body text has a line height of 22 px at 14 px.
- Texts of the dashboard, Potato Mode and the README are shorter, and both views use the same words. A failed read says "relumea could not ..." with its cause; the request id stands apart in small print. Messages name the target by its name instead of its id. Values that are not stored read "Not recorded".
- The label of a near match is `NEAR` on the map key, in the panel and in Potato Mode, its function list included. The API keeps `NEAR_MATCHING` and `near_match`.
- The block panel names its rows the same way in both views: "Last check" for the date of the last verification, "Kind" with "(exported)" or "(exported and import thunk)", "SHA-256". Similarity is printed once unless the metadata and the last check disagree. Dates read "Dec 20, 2026, 4:30 PM", ranges "0x1000 to 0x1040".
- The larger view of a pane keeps 24 px from every edge of the window, fills a phone's screen, and opens C source at the function on a whole line.
- A section or a search with nothing to show says what holds instead, for example "25 matches for "infl", none in .data. Press Enter to go to the first."
- Sections that share the address 0 come last.
- A block outside `.text` shows its first 256 bytes and how many are left. It showed 16 without a word about the rest.
- The data inspector writes a float32 with the digits it stores (49.2, not 49.20000076293945) and a very small or large number with an exponent. Such numbers ran to 309 digits.
- An address nobody serves is a page in a browser, with a link to the dashboard. It was the raw JSON body. API clients still get JSON.
- Search results name every section the same way. The open one had an "in" before it.
- The section row draws no empty frame while the dashboard loads.
- The map key fits on one line at 1440 px, also with counts of five digits. Potato Mode does the same and keeps its search, target and links in one row. On a phone an address range and a date stay on one line in the block details, and a shortcut stays beside what it opens.
- The dashboard's notices keep their close button at the right edge.
- A preprocessor directive in C source has one color. Its `#` was blue and `else` had the color of the C keyword.

### Fixed
- The original bytes of an undocumented block are the ones at its address. Once the whole binary had loaded, the pane showed the first bytes of the file (`7f 45 4c 46` for an ELF) beside the block's address, and the data inspector read those.
- A target without a `.text` section opens its first section. It showed "Coverage data unavailable" with the server's refusal, and so did a target without any section, which now says that it has no coverage yet.
- The block you open stays in view when the detail panel grows, and below a topbar with several rows of sections. The panel covered it.
- A filter for a state the section does not hold says so when every block of the section is undocumented.
- A failed read under the map uses the width of the page for its cause, and its red mark stands at the first line of the title.
- A printed page names its target, and leaves out the close button and the address of the source link, which has no meaning on paper.
- With twice the text size on a phone the search field shows the typed term, its list of matches fits the window, and the address range over the map wraps. The match count left the term no room, and the list and the range were cut.
- In forced colors `UNDOCUMENTED` and `DATA` in the key have no frame, since they are not buttons.
- The map no longer covers the lines at the sides of its frame.
- The readout over the docked panel has square corners, so no block shows through them.
- Typing a search at 1280 px keeps the topbar on one row. It wrapped onto a second and pushed the page down.
- A function whose record cannot be read still shows the bytes and the disassembly of its block. The bytes said "Loading…" for good, and the Assembly pane said there is none.
- The first lines of C source, assembly and bytes stand on one height. C source opened at its function stood 12 px higher.
- The C source of a function starts at a whole line. The further down the file it stood, the more of the line before it showed.
- Potato Mode's map header counts the blocks its key counts and the dashboard shows. It counted the cells it draws, where neighbors of one function are one cell: 290 beside a key that adds up to 618.
- An address in the disassembly keeps its column. It stood 2 px to the left and touched the bracket after it.
- A binary that is not x86 or x86-64 gets no disassembly. ARM code was decoded as 32-bit x86, so the Assembly pane listed instructions the binary does not hold. The pane now reads "No disassembly: recoverage decodes x86 and x86-64 only." and `/api/targets/<target>/asm` answers 422 `machine not supported`.
- After an upgrade the browser fetches the API's answers and the Potato Mode pages again. It kept the ones of the last release until the coverage changed.

## [12.5.3] - 2026-12-26

### Fixed

- `recoverage backup` saves a new document set when the backup directory already holds 30 stamped archives, and deletes the oldest one. Releases 12.0.0 to 12.5.2 refused it with "identical backup is no longer the newest", so a daily schedule stopped saving after a month.
- On Linux at normal zoom, the letters of the dashboard, Potato Mode and the sign-in and error pages are spaced evenly (brand 0.16.1). Chromium there rounded each letter's width to a whole pixel.

## [12.5.2] - 2026-12-26

The known issue of 12.5.0 stands: once a backup directory holds 30 stamped archives, `recoverage backup` refuses a changed document set.

### Changed
- Words stand further apart in the dashboard, Potato Mode, the sign-in and error pages and the share card. The space of the text face is narrow, and short words ran together. Code keeps its fixed width.

### Fixed
- The address in the block panel is set in the code face, like the values beside it.
- On a narrow screen `--token` stays on one line on the sign-in page, and the search hint in Potato Mode ends in an ellipsis where the field is too short for it.
- The Potato Mode footer keeps the date of the coverage on one line.

## [12.5.1] - 2026-12-26

The known issue of 12.5.0 stands: once a backup directory holds 30 stamped archives, `recoverage backup` refuses a changed document set.

### Changed
- The light theme is off-white. The page, cards, code panes and rules had a green tint, which competed with the color of a proven match. The dark theme and the map are unchanged.
- Accented letters are drawn in the brand's fonts. The wheel carries one more file per font, and the browser fetches it only for a page that prints such a letter.

## [12.5.0] - 2026-12-25

Known issue: once a backup directory holds 30 stamped archives, `recoverage backup` refuses every document set that differs from the newest archive ("identical backup is no longer the newest") and exits 1, so the schedule saves no new recovery point. Move the oldest archive to other storage before the 31st run. Every release since 12.0.0 behaves this way. A backup to one explicit file (`--to nightly.tar`) is not affected. See "Backup schedule" in `docs/RECOVERY.md`.

### Changed
- The dashboard, Potato Mode, the sign-in and error pages, the share card and the print sheet have a new look. The coverage map is a dark panel in the light and the dark theme. A proven block (EXACT, RELOC, PROVEN) is bright with a glow, every other verdict is a duller tint without one, and undocumented bytes, padding, data and thunks are dark. A block too small for a glow keeps its fill. The marks that tell states apart without color stay, and so do the printed state words.
- The state filter is also the map's key. The separate legend under the map is gone, and the states are listed in verdict order: EXACT, RELOC, PROVEN, NEAR_MATCHING, STUB, SIZE_MISMATCH, PROBLEM, LIBRARY, PADDING.
- The headline over the map says what its matched figure counts: functions whose verdict is EXACT or RELOC, library functions included. The key's first control reads "All blocks" (it was "All states"), because the key counts blocks and files a library function's block under LIBRARY. The figures are unchanged.
- The block panel shows source, assembly and bytes side by side, and in a window at least 84rem by 54rem it docks at the foot, so clicking along the map keeps the code in view. In a smaller window it stays under the map.
- The map opens with the whole section in view. When its blocks are then too small to pick out, two buttons in the map switch between the whole section and single blocks. The line above the map gives the address range, the size and how many bytes one square covers.
- Potato Mode has a small embedded stylesheet. It still runs no script and requests no other file, its cells flow to the width of a phone, and pointing at or focusing a block prints its range and state.
- Numbers in the code panes are plum and function names use the text color. Both were green, the color of a proven match.
- Command help, warnings and errors are reworded in plain language. Exit codes, event names, JSON keys and error codes are unchanged. A script that matches the text of a message should match the event name or error code instead.
- GitHub carries a wheel and an sdist for this release, the first since 10.0.0. The wheel fetches Rebrew's hash-pinned source archive and builds it during the install.
- The wheel carries two more fonts, both SIL OFL 1.1 and listed in `NOTICE`: `archivo-display.woff2`, the semi-condensed cut of Archivo that headings and figures use, and `national-park.woff2`, for the labels on the map panel. The server answers the first without a token, because the sign-in page draws with it.
- The web tools run on Bun 1.5.0, and `bun run typecheck:web` runs `bun check` in place of `tsc`, so the `typescript` package is gone. The move left the committed bundle as it was.

### Fixed
- The map is packed, laid out and painted once per load. The search index, which carries no blocks, replaced the section and did it all again.
- The map keeps its colors in a forced-colors mode. Every block was painted in the page's text color.
- Search filters the map while the reader types. It used to wait for Enter or for the field to lose focus.
- Closing the full-size code dialog returns focus to the button that opened it. It went to the top of the page.
- A notice stays on screen while it holds keyboard focus. The handlers that pause its timer never fired.
- A cached `/data` answer below the compression floor is sent without a `Content-Encoding` header. It carried `br` over plain JSON, which a browser fails to decode.
- Potato Mode no longer prints "21/0 functions matched" in a section that holds blocks and no functions.
- Potato Mode no longer scrolls sideways on a phone.

### Removed
- `recoverage.potato.ACTIVE_L`, `ACTIVE_MID`, `ACTIVE_R`, `INACTIVE_L`, `INACTIVE_MID`, `INACTIVE_R` and `FILTER_COLORS`, which held the slices of Potato Mode's drawn button images. Its controls are styled links now.

## [12.4.0] - 2026-12-17

### Changed
- Bundle Rebrew 6.168.0 (was 6.159.0), which raises the Rebrew floor to 6.168.0. Its requirements raise three floors: diskcache to 5.6.4, pyyaml to 6.0.5 and typer to 0.29.4, so the `[[tool.uv.dependency-metadata]]` mirror follows and `uv.lock` moves those three packages; their licenses are unchanged. `pyproject.toml` and `uv.lock` name the tag archive by SHA-256, and the CI source clone pins the matching tag and commit (`tools/ci_clone_rebrew.sh`).

## [12.3.0] - 2026-12-17

### Changed
- Bundle Rebrew 6.159.0 (was 6.158.0), which raises the Rebrew floor to 6.159.0. Its requirements are those of 6.158.0, so the `[[tool.uv.dependency-metadata]]` mirror and the locked packages are unchanged apart from Rebrew itself. `pyproject.toml` and `uv.lock` name the tag archive by SHA-256, and the CI source clone pins the matching tag and commit (`tools/ci_clone_rebrew.sh`).

## [12.2.0] - 2026-12-17

### Changed
- Bundle Rebrew 6.158.0 (was 6.157.0), which raises the Rebrew floor to 6.158.0. Its requirements add pyelftools (at least 0.33, below 0.34), so the `[[tool.uv.dependency-metadata]]` mirror lists it and `uv.lock` adds pyelftools 0.33; the license inventory admits that release, whose LICENSE is a public-domain dedication. `pyproject.toml` and `uv.lock` name the tag archive by SHA-256, and the CI source clone pins the matching tag and commit (`tools/ci_clone_rebrew.sh`).

## [12.1.0] - 2026-12-15

### Added
- Retained snapshot operations are served on Windows. They were refused `invalid-request` ("retained snapshot operations are not supported on Windows") because Rebrew's `confined_snapshot_config` refused every path whose text held a backslash; Rebrew 6.157.0 checks path components instead, so a Windows path passes and a POSIX file name holding a backslash is still refused. The retained tests that were skipped on Windows run there again, except the `ops serve` SIGTERM drain test, which Windows cannot run (`Popen.terminate` is `TerminateProcess` there).

### Changed
- CI and `make setup` pin uv 0.13.15.
- Bundle Rebrew 6.157.0 (was 6.156.0), which raises the Rebrew floor to 6.157.0. Its requirements equal 6.156.0's, so the `[[tool.uv.dependency-metadata]]` mirror changes only its version and no other locked package moves. `pyproject.toml` and `uv.lock` name its tag archive by SHA-256, and the CI source clone pins the matching tag and commit (`tools/ci_clone_rebrew.sh`).

### Fixed
- On Windows the target-binary digest memo was often never filled, so every op re-read and re-hashed the project's binaries: a path stat reports `st_ctime_ns` as creation time and `fstat` as change time, and the two stamps of one unchanged file disagreed. Windows stamps now use `st_birthtime_ns`, which both report alike.

## [12.0.0] - 2026-12-14

### Added
- `CoverageDocumentError` is importable from the top level and is both a `RecoError` and rebrew's `CoverageTomlError`, so a single `except RecoError` now catches a broken coverage document read through `recoverage.server` (previously only `"except CoverageTomlError"` importing rebrew caught it); `parse_ascii_int` and `reporting.render_export` now raise `ConfigError` (still a `ValueError`) instead of a bare `ValueError`, for the same single-handler reason.
- `recoverage.configure_security(allowed_hosts=...)` now accepts any collection of hosts (`LOOPBACK_HOSTS`, a set, a list), so the exported tuple passes directly without `set(...)`, and a bare string for either collection argument is refused instead of read character by character; the installed policy is readable from the top level through `recoverage.cors_enabled()`, `recoverage.cors_allowed_origins()` and `recoverage.allowed_hosts()`, and `RequestBodyTooLargeError` carries `limit`/`declared` for programmatic handling instead of message-only text.
- `recoverage.configure_startup` and its read-back `recoverage.startup_config()` are importable from the top level beside `configure_security` and its readers, so the documented WSGI-mount walkthrough needs no reach into the routeless `recoverage.server` module; a bad CORS origin now names `cors_allowed_origins` (not `auth_token/...`) and a bare string names only the argument that received it.
- Two untrusted-input surfaces now have seeded fuzz campaigns: the whole `Cookie` header (duplicate names, quoted values and junk pairs judged against the stdlib jar the gate reads, not only a single interpolated pair), and the `GET /api/events` stream lifecycle (close racing iteration from another thread, close before the generator starts, and double close, each asserting the client slot is freed exactly once and no frame follows the close).

- Every `RecoError` subclass is importable from the top-level `recoverage` package: `ConflictError`, `InvalidRequestError`, `NotFoundError` and `SourceRefusedError` from `recoverage.ops`, and `RequestBodyMalformedError` and `RequestBodyTooLargeError` from `recoverage.server`, join the subclasses already exported there, so `except RecoError` and `except <specific subclass>` can both name the class from the one import. The module-level imports (`from recoverage.ops import InvalidRequestError`) are unchanged.

### Breaking

- Coverage documents are read through Rebrew 6.156.0's strict reader, which refuses as unreadable (`503` on the target's routes) documents that 6.148.2 read: two function or global rows sharing a VA, including two rows at VA 0; a negative VA, size or `fileOffset` on a section, function or global row; a verify result whose `va` is not an integer (a string such as `"0x1000"`); a negative or reversed cell; and any key the document format does not define (for example `match` on a verify row). The refusal text is Rebrew's (`functions duplicate va 0x1000`, `functions[0] size is -1, expected non-negative`). Recoverage's own checks that ran after Rebrew's reader for those cases are gone. It still refuses a negative section size, `unitBytes` or `columns` in its own words before Rebrew reads the document, and overlapping cells, a cell past its section's end, a zero span, an unknown cell state and two verify results sharing a nonzero VA. Rewrite or re-export an affected document with the pinned Rebrew.
- `/api/targets/<target>/data` no longer carries `summary` or `function_stats`: the bundled SPA reads both from `/api/targets/<target>/stats` (and Potato Mode reads them server-side), so every `/data` re-sent them unread. Read `summary`/`by_status` from `/stats` instead; the section figures in `/data` (`section_cell_stats`, the section rows) are unchanged.
- A cell with the default `span` (`1`) no longer spells `span` in `/api/targets/<target>/data` cells: the key is omitted where it was always `1`, so the payload shrinks (~9 B raw per cell on the largest section). A reader that required the key reads a missing `span` as `1`, as the bundled ones do (`cell.span ?? 1`); a cell with any other `span` still spells it.
- `recoverage ops serve` now refuses a non-loopback `--host` unless `RECOVERAGE_ALLOW_REMOTE=1` is set, matching the dashboard's remote-bind acknowledgment: the ops endpoint is token-authenticated but served over plaintext HTTP, so `--host 0.0.0.0` previously published it on every interface with no confirmation. Bind loopback or set the acknowledgment to keep a remote bind.
- `RECOVERAGE_SNAPSHOTS` and `RECOVERAGE_BACKUP_DIR` values carrying leading or trailing whitespace are now refused at startup with a named error instead of naming a directory with spaces in its path, which read as a healthy empty dashboard. Unset the variable or remove the padding; an unset or unpadded value behaves as before.
- The `capstone` extra floor is raised from `capstone>=5.0,<6` to `capstone>=5.0.9,<6`: a deployment pinned to a `capstone` older than 5.0.9 in the `capstone` extra no longer resolves. The default install (without the extra) is unchanged.
- The `typer` floor is raised from `typer>=0.27.2,<1` to `typer>=0.29.3,<1`: a deployment pinned to a `typer` older than 0.29.3 no longer resolves. The JSON error hook patches the exceptions in typer's vendored `typer._click` namespace, which first ships in 0.29.3; below it the hook named the public `click` classes typer never raises, so JSON-mode parse errors went un-enveloped.
- Removed `recoverage.backup::verify_archive_command`, a thin wrapper with no caller in this tree; call `recoverage.backup.verify_backup` instead, which verifies an archive without restoring it and takes the same directory lock the wrapper took when the archive's directory exists. The `recoverage verify` command is unchanged.
- A missing file on `/src/<path>`, `/original/<path>` and `/files/<target>/source/<path>` now answers the `{"error", "code", "detail"}` JSON 404 envelope (with `Cache-Control: no-store`) instead of the framework's HTML error page; a consumer keying on the HTML body for "not found" must key on the envelope now, as every other failure on those routes already required.
- `recoverage ops serve` now refuses a present-but-empty `RECOVERAGE_OPS_ALLOWED_HOSTS` or `RECOVERAGE_OTLP_ENDPOINT` at startup (the variable unset still leaves OTLP export off and the allowed-hosts list empty); an empty value previously read as "off" while the rest of the environment treats set-but-empty as unconfigured. Unset the variable or give it a value.
- `RECOVERAGE_TOKEN` and `RECOVERAGE_OPS_TOKEN` values built from fewer than eight distinct characters (a repeated placeholder such as `"x" * 32`) are now refused at startup beside the 32-byte floor they already cleared: the byte count alone passed them, and a repeated-character token is the first guess any placeholder-secret list tries. Replace the value with a generated one (for example `openssl rand -hex 32`); a token with eight or more distinct characters is unchanged.

### Changed

- Upgrade the Python and frontend dependencies to their newest releases within the declared ranges: bottle 0.13.5, cachetools 7.3.6, idna 3.22, playwright 1.66.0, python-slugify 9.2.1, rapidfuzz 3.14.7, ruff 0.17.7, zstandard 0.26.0, and the `dev` extra's `ty` pin 1.4.0 (its `unused-awaitable` rule is now `unused-coroutine`); oxlint and `@oxlint/plugins` 1.97.0, preact 11.3.0, vite 8.4.2 and `@types/node` 26.6.12, with the dashboard bundle rebuilt.
- Bundle Rebrew 6.156.0 (was 6.148.2), which raises the Rebrew floor to 6.156.0 and lets cachetools move to 8.0.5. `pyproject.toml` and `uv.lock` name its tag archive by SHA-256, the `[[tool.uv.dependency-metadata]]` mirror equals its requirements, and the CI source clone pins the matching tag and commit (`tools/ci_clone_rebrew.sh`).
- CI fixes: `SHELLCHECK_SHA256` now names the real shellcheck v0.9.0 linux x86_64 tarball (the old value matched no release asset), the Windows test leg runs the uv cache report under bash instead of PowerShell, four `ci.yml` lines are wrapped under yamllint's 100-column cap, the lint job installs yamllint into a venv with `uv pip install --require-hashes` (uv 0.13.10's `uv tool install` has no `--require-hashes` and does not check hashes in a constraints file), and the test job installs HTML Tidy 5.8.0 from the htacg/tidy-html5 release on Linux and Windows, checked against the new `TIDY_DEB_SHA256` and `TIDY_WIN_ZIP_SHA256` pins (Ubuntu 24.04's apt serves 5.6.0 and Chocolatey has no 5.8.0), and from Homebrew's `tidy-html5` formula on macOS.
- The coverage-map area (the `Mark`, `MapArea`, `describeMapArea`, `UnreadableNotice` and `UnreadableList` components and helpers) moved from `web/app/App.tsx` to `web/app/components/MapArea.tsx`, and `make test-one` now requires HTML Tidy 5 only when the selection includes `tests/test_potato.py` (the full `make test` gate still requires it unconditionally), so a fresh clone without HTML Tidy can run a single non-potato test file while `App.tsx` stays under the frontend length budget. `UnreadableList` remains importable from `App.tsx` for the test harness that imports it there.
- The design, principles, ideas and threat-model documents now title the product with the shipped wordmark (`recoverage`, lowercase) instead of mixed-case spellings (`ReCoverage`/`Recoverage`) that no shipped surface uses; the document bodies keep their sentence-case product name.
- The log line layout (`LOG_FORMAT`/`LOG_DATEFMT`), the clock stamp filter and the structured formatter moved from `recoverage.cli` to the leaf module `recoverage.logging_setup`, so the `ops` worker renders its dispatch lines through them without importing the CLI; the `ops` worker no longer imports `recoverage.cli`. `recoverage.cli.LOG_FORMAT` and `recoverage.cli.LOG_DATEFMT` remain as compatibility re-exports of the identical objects, as does `recoverage.logfmt`, so `recoverage.cli.LOG_FORMAT`, `recoverage.logfmt.LOG_FORMAT` and their siblings resolve to the same objects `logging_setup` defines rather than a second copy.
- `check-backup` now verifies every stamped archive in the retention set, not only the newest, and every unstamped `*.tar` slot beside them in a mixed directory: a corrupt oldest archive -- the recovery point a logical-corruption restore reaches for -- failed that restore while the freshness monitor still reported fresh, as did a corrupt rolling slot beside a healthy stamped set. `recoverage verify` now also names the project paths the archive does not carry (`Left out` / `left_out`), recomputed on read-back, so a copied real export no longer re-proves as self-contained. Prune deletions and a completed restore's staging cleanup now fsync the containing directory, and a failed fsync of the portable parse cache's directory is logged instead of swallowed, so a crash cannot resurrect pruned archives or an interrupted-restore leftover over a completed restore.
- `recoverage ops call` now validates the `RECOVERAGE_*` environment (unknown variables and the snapshot override) before reading its request, and exits with a message on stderr when it is invalid, matching the dashboard commands instead of serving live projects under a misspelled `RECOVERAGE_SNAPSHOTS`.

### Fixed
- Potato Mode counts now use digit grouping and agree in number: the match total, the pager (`Page 1,234 of 5,678`), the functions-list header and the detail panel's `Block` index rendered bare beside grouped byte and block counts on the same page, and a one-row list read "(1 results)". The page remains fixed English, so grouping is the en-US separator its other counts use.
- A route segment naming a target or file whose filename is not valid UTF-8 (for example `coverage-GAME\xff.toml`) now resolves on the API and file routes: the percent-decoder reads the invalid escapes with `surrogateescape`, the inverse of the quoting the link was built with, instead of leaving the segment percent-encoded, which named a literal `GAME%FF` no snapshot is keyed by (and answered an unbuilt target's empty snapshot); Potato Mode's query reader already resolved it. Indic conjuncts (a consonant after a virama) likewise now count as one grapheme cluster in the shared search-term length and truncation helpers, so a cut no longer leaves a dangling virama and the 500-grapheme cap charges one per conjunct.
- The JSON error envelope now names coverage that is present but unreadable (a document that does not parse, or the selected target's inputs that cannot be read) with kind `unreadable` instead of `usage`: both faults exit 2, so a script keying on `kind` read a broken document as a bad flag. Exit codes are unchanged; the clispec `errors` map declares the new kind at exit 2 beside `usage`.
- A real leap day in year 0 (`0000-02-29`, divisible by 400) now renders as that day in the SPA's document-stamp formatting instead of echoing the raw string as a day the calendar does not have: the calendar-existence check built its reread instant at the literal year, and `Date.UTC` maps years 0-99 onto 1900-1999, where 1900 is not a leap year, so the day rolled into March before `setUTCFullYear` could judge it in year 0. The check now builds at a leap-year stand-in (2000) and lets `setUTCFullYear` roll February 29th into March 1st exactly for non-leap literal years, so impossible leap days (1900, 2100) are still refused. The clone helper's lock wait likewise gains a wall-clock deadline beside its poll counter: counting `sleep 1`s understated elapsed time across a suspend or stop, stretching the named timeout to however long the machine slept instead of refusing at the bound.
- `recoverage check` verdict (and SKIP) lines now escape control characters in the target id and section name with the same `terminal_safe` spelling the `stats` table applies: a hostile coverage document's section name carrying a newline could forge a second `PASS:` line in the output a CI reader scans, beside the real verdict, and a carriage return overwrote the line in a terminal. The `_secho` helper likewise no longer exempts carriage return from its sanitizer, which has no structural use in a message this program builds.
- The wheel normalizer now pins member order, the zip origin spelling and the deflate level beside the modes and timestamps it already pinned, and refuses a wheel carrying one member twice instead of collapsing it to its last copy: the same wheel normalized on two machines (different filesystem walk order, different host OS) previously hashed differently under one `SOURCE_DATE_EPOCH`. `make build` likewise drops the stale `build/` tree and egg-info before `uv build`, which copies refreshed products in but never deletes a removed source's copy, so a renamed module could ride into the next wheel from a previous local build.
- A read-only snapshot directory can now be backed up: `recoverage backup` only reads the coverage directory, but taking the cross-process lock there tried to create its lock file inside it and refused with a permission error, so snapshot media mounted read-only beside its backups could not be archived at all. The source lock now degrades to a no-op exactly where no process can write the directory (the degradation a read-only archive directory already had for the read-only sweeps); a writable directory whose lock file fails transiently still refuses. Restore and drill destinations keep the hard refusal, which now names the remedy (`make it writable`) instead of only the permission error.
- A regenerate re-send no longer gets a second 10-minute deadline: `postRegen` arms one `AbortController` for the whole action and both sends share it, so a lost response cannot leave two live handler threads for one click or hold the reader for 20 minutes behind a minutes-long pipeline; the re-send still carries the same idempotency key and is still answered from the server ledger or as in-progress.
- The installed wheel now carries a `Maintainer` metadata field naming the same person as its `Author` field and the LICENSE holder, declared through PEP 621 `maintainers`: without it the shipped METADATA named an author but nobody a distro packager could contact about the artifact itself. The README install example likewise now installs the newest published wheel (11.3.0) instead of the 10.0.0 wheel three majors stale, which pinned an older bundled Rebrew than the current release.
- The dependency records no longer name `tailwind-merge` as shipped: it left the bundle when `cn()` dropped the merger (see the `cn.ts` note), and the README table and the supply-chain description now list only `clsx` and `class-variance-authority`, matching `NOTICE` and the browser SBOM. A lockfile gate now also refuses a resolved pre-release in either tree without a named exception (`gensync@1.0.0-beta.2`, forced by `@babel/core`'s own floor, is the one recorded exception), and `bunfig.toml` pins `ignore-scripts` beside the registry so a bare `bun install` cannot run postinstall scripts outside the gated recipes.
- The two shipped OFL fonts (`archivo.woff2`, `jetbrains-mono.woff2`) are now recorded by sha256 in `brand-source.json` beside the relumea tokens, icons and `status_colors.py` copies they ship with, and `NOTICE` says so: until now the record named only the text copies, so a swapped or edited font binary reached the wheel with no digest to contradict the `copied from the relumea brand files` credit.
- The gate's HTML-validity arm no longer passes without judging: `make test`/`make test-one` and the CI test job now install and require HTML Tidy 5 (`ensure-tidy` / per-OS install steps, `RECOVERAGE_REQUIRE_TIDY=1`), so a missing tidy fails the Potato render cases instead of xfailing them INCONCLUSIVE green on every leg. A bare `pytest` probe without the knob keeps the loud INCONCLUSIVE xfail. The CI install steps now also refuse a non-5 tidy at the step itself (the Makefile's `ensure-tidy` refusal, repeated per OS), so a runner image whose OS repository ships tidy 4 -- or macOS's bundled Apple tidy -- fails the install naming the version floor instead of reddening the validity arm; tidy remains the one tool fetched from the OS package manager, with that version gate as its pin.
- `/api/events` now refuses a cross-site browser request (a present `Origin` naming another origin, or `Sec-Fetch-Site: cross-site`) before reserving a stream slot: any webpage a victim visits could previously open an `EventSource` to a loopback dashboard with no credential and hold streams until the 32-client cap starved the operator's own SPA. Same-origin and CORS-allowlisted origins, and headerless non-browser clients, are admitted as before.
- Restore's staging creation and a forced discard of an interrupted-restore leftover now fsync the containing directory before the publish replaces any document, closing the last ack'd-before-durable window in the restore path: a crash could previously lose the `.restore-*` entry (and the ``previous/`` holding the only copy of the pre-restore documents) while the publish reported success. `make backup-drill` (also in `make all` and CI) now proves the whole backup path end to end on every merge -- synthetic coverage, verified archive, drill-restore, loader read-back -- so the restore is exercised against the shipped code continuously rather than only when an operator remembers the quarterly drill.

- Builds are no longer steered by a local env file left in the tree: every `uv run` through the Makefile now refuses `.env` discovery like the stdlib runner already did, local env files are gitignored and excluded from the sdist (the tracked template still ships), and the production bundle build no longer inherits the dev-proxy variable, so an empty or padded value that used to reject the Vite config load now leaves `make web-build` reproducible from any shell. `make python-sbom` likewise drops a `--no-env-file` flag `uv export` never accepted, which failed the recipe outright.
- A lone surrogate in text a page or payload interpolates (a `surrogateescape` filename byte, an unknown cell state a document spelled outside UTF-8) no longer raises `UnicodeEncodeError` out of the HTML error page, the Potato error pages or the `/data` cells payload: those surfaces sanitise it to U+FFFD, the same policy the JSON wire already applied, instead of turning a 404/503 into a 500.
- Windows renames onto a still-open destination (sharing violation) were a bare-rename race in the portable parse cache, the backup/restore publish path and the four generator publishers: the cache write failed its once-warning, a restore could abort mid-publish, and a generator could fail its publish, where POSIX renames over an open file unconditionally. Those renames now retry the transient refusal on `nt` and propagate a persistent one; the install docs likewise name musl and free-threaded hosts as unqualified for the prebuilt `python-flirt` wheel (PEP 508 cannot distinguish them), to be built from the maintained sdist.
- `recoverage backup` now refuses a snapshot directory that changes while its documents are being read (an export landing mid-read) instead of archiving a mixture of two builds that verifies cleanly, and `recoverage restore --force` can now clear a dangling symlink at a stale document name instead of refusing every later restore.
- `/api/health` now reports `degraded` when a packaged SPA shell asset (`index.html`, `app.js` or `style.css`) is unreadable, naming the missing files in a new `shell.assets` block: a bad deploy dropping `app.js` inlined an empty script that cannot function while every coverage-document check stayed green, so the probe answered healthy beside a broken dashboard. The degraded-shell, payload-budget, coverage-cache-prune, binary-stamp and disassembly-retry warnings now also carry structured `event=` fields, so they group with the rest of the structured log lines instead of arriving as bare prose.
- The binary memo gate behind `/asm` and `/bytes` now folds the requested target spelling (NFC composition plus case folding, as `coverage_for`, the API's target check and the CLI already did) instead of comparing byte-for-byte: an NFD spelling of a configured target -- the decomposed form a macOS filesystem returns for its own filenames -- resolved its coverage but read as unknown to the gate, so the binary was re-read from disk uncached on every request.
- `recoverage ops call` now runs its log handler at `RECOVERAGE_LOG_LEVEL` (like `ops serve`) and refuses an unparsable value at startup on stderr instead of dispatching at a hard-coded `INFO`; `recoverage backup --to` now refuses a present-but-blank or whitespace-padded path instead of falling back to `RECOVERAGE_BACKUP_DIR`/the default or writing a file of spaces.
- The shipped distribution now attributes the relumea design tokens, icons and `status_colors.py` copied from `relumea/ai.relumea.brand`: `NOTICE` names the upstream repository, the pinned commit and every copied file, and the sdist ships `brand-source.json` beside them, so a consumer can trace the grant for code compiled into the browser assets and shipped as a module instead of receiving it under no named origin. Declared runtime and extra requirements now also refuse a pre-release floor, matching the build group, so a re-lock cannot take a beta through a bounded range a consumer's installer reads.
- `recoverage verify` and `verify-backups` now name the project paths an archive left out, as `recoverage backup` does: the verified archive's `left_out` is recomputed from its archived documents instead of reading as empty, so a verified backup of a real export no longer reports that nothing was left behind.
- `/api/health` now reports `degraded` when the newest coverage document is stamped in the future (clock skew between the build and serving hosts, a restored tree, or `touch` with a future date): a negative age never exceeded the staleness bound, so future-stamped coverage read healthy until the serving clock caught up, however old the data really was. The backup freshness monitor already refused its archives for the same reading.
- The seven `RECOVERAGE_REQUIRE_*` test-gate switches that `make test`, `make test-one` and `make test-browser` export are now registered configuration names: a shell that exported one no longer refuses every `recoverage` command as a misspelling, the failure the fuzz knobs and `RECOVERAGE_BACKUP_DIR` already had their fixes for. An empty or whitespace-bearing `RECOVERAGE_DEV_API` now refuses the Vite dev server at startup naming the variable, instead of proxying every request to an empty target.
- Browser error pages (router-rejected verbs, missing files, unhandled failures) are now lang-tagged, titled, landmarked documents in the reader's theme with a visible focus ring, instead of the web framework's default page, which announced in no language, carried no `main` landmark and printed the request path unescaped; `/api/*` keeps its JSON envelope unchanged.
- The code viewer dialog is now a native modal dialog: the background is inert and Tab cycles inside it by platform guarantee, Escape closes through the one teardown, and focus returns to the opener, replacing the hand-rolled inert sweep and key trap that a missed cleanup could leave stranding keyboard focus behind the dashboard.
- The recovery schedule in `docs/RECOVERY.md` now includes a monthly automated `restore-drill` cron line, so a restore is executed on a schedule rather than only when an operator remembers to run one. The line drills into a fresh dated directory and removes it on success, so the next month's drill does not refuse as a dirty directory holding last month's set; a repeat `backup --to` over unchanged documents likewise republishes a slot past the overdue bound instead of converging on an archive `check-backup` already refuses, so a nightly schedule over unchanged coverage stays fresh.
- `/api/health` now reports `degraded` while requests are failing: a 5xx
  finished (or re-bucketed into 5xx by the error handler) inside the last
  minute degrades the probe, joining the missing-document, watcher, cap and
  locked-peer reasons, and the recovery past the window clears on the next
  probe instead of reading the lifetime error rate forever. A missing or
  unreadable packaged asset also logs its WARNING once per failure instead
  of once per request, matching the health probe's own transition logging.
- A serve that exits while its deferred browser opener is still probing the listener no longer opens a tab for a successor serve that later binds the same port in the same process: the opener reads a death signal set on every serve exit path, so a dead serve stays silent whichever listener answers.
- The deferred browser opener no longer burns its once-latch on a launch that never took: a failed opener (a headless box) and a cancellation landing after the claim both release the latch, so a retry of the same serve's opener launches again instead of finding the claim held by a tab that was never opened; a successful launch still suppresses duplicate openers.
- The wheel check now reads the man page, the `LICENSE`/`NOTICE` license
  files and the `py.typed` marker off the built wheel itself, not only the
  bundle assets, so a wheel that dropped any of them fails the build
  instead of installing silently incomplete. The normalized sdist no
  longer carries the empty generated `.egg-info` directory either.
- Potato Mode's function-source pane now caps the file it reads at 1 MiB of BYTES (the bound the raw-bytes pane reads through) instead of 1 MiB of characters, which held three times the stated bound for a CJK source and could cut between the two Regional Indicators of a flag; the cut now keeps grapheme clusters whole and never manufactures a replacement character out of a multi-byte character the cap halved. The ops worker and the backup/document JSON readers likewise decode their bodies as UTF-8 explicitly instead of handing bytes to `json.loads`, whose BOM sniffing accepted UTF-16/32 bodies the dashboard's JSON endpoints refuse.
- The default `build` dependency group no longer leaves `cffi` and `packaging` unbounded: `cffi>=2.0.0b0,<3` and `packaging>=26.3,<27` now carry the same upper bounds as every other declared dependency, so a source build cannot silently take a new major of either for the hashed build backend. The `cffi` floor is now the stable `>=2.0.0,<3` (the lock already resolved 2.1.1), so a re-lock cannot take a pre-release for the hashed build; `packaging` stays declared in both the `dev` extra and the `build` group, because a `--no-dev` sync still needs it for the hashed `setuptools` backend.
- A repeat backup to an explicitly chosen path over unchanged coverage documents now succeeds by verifying the existing archive instead of refusing it; a repeat over changed documents now replaces the rolling slot after staging and verifying the new archive, atomically publishing it and restoring the previous verified archive if that verification fails (stamped default archives are still never overwritten), so the documented `backup --to nightly.tar` schedule keeps refreshing instead of refusing forever while `check-backup` reads the stale slot as fresh by manifest age.
- Backup pruning now verifies every retained archive before deleting anything, instead of only the oldest survivor, and `recoverage check-backup` also verifies the oldest retained archive; a corrupt survivor anywhere in the retention window no longer lets a prune delete the pre-corruption copies around it, and the daily freshness monitor now re-proves the archive a logical-corruption restore reaches for. The restore runbook schedules the monthly `verify-backups` sweep the whole-set re-proof now depends on.
- A restore now syncs the staging `previous/` directory and the coverage directory after each published move, not only once at the end, so a crash mid-restore cannot lose the saved pre-restore originals or resurrect a partially moved set; a prune likewise syncs its directory after unlinking the archives it removes.
- Restoring a backup now refuses member names Windows treats as devices (`CON`, `NUL`, `COM1`–`COM9`), alternate-data-stream names, and names ending in a dot or space, which previously restored on POSIX and failed opaquely on Windows.
- An empty `NO_COLOR` spelling now disables color output, as the `no-color.org` convention reserves: presence of the variable, not a non-empty value, is the switch.
- Disassembly of a big-endian binary now reads the image width from the endianness the ELF header declares instead of always reading little-endian.
- `recoverage.logfmt` and `recoverage.logging_setup` no longer define two copies of the log formatter, filter and stderr handler: `logging_setup` owns the one implementation (including `configure_root_logging`) and `logfmt` re-exports the identical objects, so a handler installed through either spelling is recognised and replaced by `configure_root_logging` instead of stacking a duplicate that printed every line twice.
- An empty section and an empty Potato function list now name the next step (the sibling sections, or the map) instead of only reporting that nothing was found; closing a detail panel returns focus to its invoker, and Potato links stay visible under forced-colors mode.
- The CI test matrix names versioned macOS and Windows runner images (`macos-15`, `windows-2025`) instead of the floating `macos-latest` and `windows-latest` labels, the `node_modules` cache key carries the runner architecture with a same-arch prefix fallback, and the lint job installs yamllint from the hash-verified pinned wheel instead of an unhashed index resolution, so a CI run no longer depends on which runner image or index bytes the fleet serves that week.

## [11.3.0] - 2026-12-12

- Publish the current coverage tools after checking compatibility with the pinned Rebrew release.

## [11.2.2] - 2026-12-12

### Changed

- Pin Rebrew 6.148.2 for the dashboard and CI.

## [11.2.1] - 2026-12-12

### Changed

- Pin Rebrew 6.148.1 for the dashboard and CI.
- Include the project-relative file and, when available, the 1-based line in source refusal replies.

### Fixed

- Reject portable coverage documents with negative section sizes, unit sizes, or column counts before Rebrew normalizes those values to zero.
- Preserve signed section addresses and refusals for invalid file offsets in portable documents.
- Keep decimal and rational coverage counts exact when flooring coverage percentages.
- Keep draining dashboard startup output during smoke tests so the server can finish its banner.

## [11.2.0] - 2026-12-12

### Changed

- The first `/data` reply no longer carries the function's `search_index`: the part of the payload that grows with the function count (260 KB compressed at 40,000 functions, against 62 KB for the cells the first frame waits on) was served on every first load whether or not the search box was ever opened. Cell requests pass `index=0`; the index is fetched on its own request on search focus/change and once on idle after the first frame, and a failed fetch reads as a retryable status line instead of no matches. `/api/targets` now joins its shell preload at high fetch priority and `/stats` asks low, behind the cells it used to compete with.

- Static-analysis gates tightened where the tree already passed: ruff now enables `PLR1730` (an `if`/`else` assigning `min`/`max` of one value must use `min`/`max` itself) and `PLW0108` (a lambda that only forwards to a function is written as that function); `ty check` runs with `--error-on-warning`, so a warning is a failing verdict rather than advice that scrolls by in CI; `make yaml-lint` also lints `.yamllint.yaml` and `renovate.json`, and `make shell-lint` runs shellcheck at `--severity=style` instead of its default floor; `documents._LIVE_CHECKED` now declares the `_LIVE_CHECKED_MAX` ceiling its liveness sweep enforces, which the bounded-container gate requires of every container the package fills.

### Fixed

- `recoverage ops serve` no longer hangs before its banner on hosts whose resolver never answers a reverse lookup (seen on macOS runners): the server took `server_name` from `socket.getfqdn` of its bind address, which nothing reads, and now takes it from the address itself.
- On Windows the documents cache prune deleted nothing, because `DirEntry.stat()` reports inode 0 there and the identity re-check never matched; it now reads `DirEntry.inode()`. A re-spelled source path keeps its forward slashes on Windows, and `tools/bundled_js_inventory.py` retries its rename while a concurrent writer's rename lands.
- The lint job installs the pinned yamllint (1.33.0) instead of the runner image's 1.38.0, which `make yaml-lint` refused.
- `make web-lint` failed on a clean tree: six `unicorn/prefer-code-point` findings on the ASCII-digit reads in `web/app/lib/format.ts`, introduced by the cheaper stamp fields without a suppression. The reads that remain are now suppressed with the reason beside them (a matched stamp's digits are ASCII at fixed offsets, so `codePointAt` buys nothing), the year read reuses `stampField`, and the committed `app.js` bundle is regenerated to match `web/` (it had drifted from several `web/` commits; `make payload-budget`: 46,548 B brotli, 49,964 B zstd, 53,983 B gzip).

- Live projects are now held to the same document integrity rules as portable snapshots: a live snapshot carrying overlapping cells, a cell past its section or with an unknown state, a negative section size, or two function/global/verify rows sharing one VA is filed as that target's unreadable failure (reachable as `unreadable` on `/api/targets` and `/api/health`) instead of serving figures derived from rows that double-count or silently collapse. The portable reader always refused these; the live view, derived by Rebrew from canonical inputs, was served unchecked, so the two modes answered one corrupt build differently. Validation runs once per snapshot object and is memoized for the view's lifetime.
- `make python-sbom` now pins `LC_ALL=C`, `TZ=UTC` and `umask 022` like every sibling artifact recipe (`build`, `web-build`, `browser-sbom`/`browser-sbom-spdx`, `vendor-manifest`, `regen-oxlint`): it was the one recipe writing an uploaded artifact without them, so its bytes could follow the caller's locale, timezone and umask instead of `uv.lock` alone.
- Backup writes now enforce the same size ceilings the archive reader enforces, on the bytes actually read: a coverage document a rebuild grows past its stat between the sizing check and the read is refused at the one-member limit instead of being held whole in memory first, and documents together over the total archive limit are refused member by member during the read instead of after a tar is built that the reader's header pass would refuse on sight. The persisted parse cache read is bounded the same way, so an oversized slot file is a miss (the document is parsed and the slot rewritten) rather than a whole-file `json.load`. A failed exclusive-create publish (the Windows fallback in `backup._atomic_write`) removes its partial destination before propagating, so a retry starts from no destination instead of meeting the partial file as "already exists".
- Documentation corrections: `ops.coverage_export` docstrings now name the `decomp.dev` format the op accepts, the Potato grid notes in `docs/DESIGN.md` drop the removed `_CELL_INSET` image inset and name `_coverage_map` with the 27px column width the code uses, and the payload figure in `docs/USER_STORIES.md`'s load diagram matches the re-derived 46,593 B brotli the prose on the same page quotes.
- Section switches no longer wait a full round trip for their cells: hovering or focusing a section tab now starts its `/data` fetch, and `/data` itself asks for high fetch priority like the pane fetches already did, instead of being scheduled behind the shell's low-priority font preloads. The committed `app.js` bundle is regenerated to match `web/` (`make payload-budget`: 46,028 B brotli, 49,419 B zstd, 53,400 B gzip, against the 90,000 B budget).
- `make test` failed one test and `make check-bundle-clean` reported a stale bundle on a clean clone: the perf commits that switched the coverage-map count to an indexed walk changed `web/` without updating the source pin in `tests/test_server.py` or rebuilding the committed `app.js`. The pin now names the indexed walk, the bundle is regenerated, and the payload figures quoted from it are re-derived (`make payload-budget`: 46,593 B brotli, 49,888 B zstd, 54,105 B gzip). `make test-browser` now probes `BASE_URL`'s port before its sync/install and names the `recoverage serve` command to run, instead of downloading Chromium and only then failing at collection for want of a server.
- `tools/normalize_sdist.py` recorded the sdist's executable bit from each member's incoming mode, so two builds of one commit whose trees differed only in stray exec bits shipped different archives for identical contents (the wheel already masked this by recording 0644 regardless). The executable member is now keyed on path alone (the tracked `100755` files), pinned in `tests/test_build.py`.
- `make web-build` (and so `make build`) pins bun's and uv's caches to tree-local `.bun-cache/`/`.uv-cache/` (already gitignored) instead of `$HOME`: a build that cannot write the home cache failed there rather than in its own step, and a shared home cache let one checkout's state decide another's install. The caches stay caches; the lockfiles still decide the contents.
- The Tailwind content sources are pinned in `web/app/index.css` (`@source` per directory) instead of inherited from automatic detection, which scopes itself by the nearest `.git`: a tree with no `.git` -- the copy the CI reproducibility build stages -- emitted a stylesheet with utilities stripped, so the two builds of one commit disagreed. The committed `app.js` bundle is regenerated to match `web/` (it had drifted from the `isDimmed` source), and the payload figures quoted from it are re-derived (`make payload-budget`: 45,898 B brotli). `make clean` now also removes the tree-local bun/uv caches, and `make regen-full-fold` regenerates the SPA fold table under the locked interpreter.
- `ensure-bun` refuses when the pinned bun version cannot be read from `package.json` (`packageManager`) instead of warning and bundling with whatever bun is on `PATH`: an unreadable pin is no pin, so a `packageManager` edit that broke the `sed` reading shipped a committed bundle no pinned checkout reproduces. The vendored anti-slop manifest (`tools/oxlint/anti-slop.manifest.json`) is regenerated for the two rule files whose hashes had drifted from the tree. The committed `app.js` bundle is regenerated to match `web/` (it had drifted from the hex-dump offset-width hoist in `web/app/lib/bytes.ts`), and the payload figures quoted from it are re-derived (`make payload-budget`: 46,390 B brotli, 49,585 B zstd, 53,775 B gzip).

## [11.1.0] - 2026-12-12

### Changed

- Hash-pin the portable FLIRT build backend, and bump the pinned `astral-sh/setup-uv` action. This release publishes no wheel.

## [11.0.0] - 2026-12-10

### Breaking

- D-engines10-720. The ops `coverage_map`, `coverage_gate` and `coverage_export` answer 422 `source-refused` "a source cannot be read for coverage: <file>:<line>: ..." when Rebrew refuses a target source (a metadata tag in a comment, a malformed address anchor). The live path answered 400 `invalid-request`, which the backend reads as a request it built wrong, and the retained (trusted) path answered 500 `engine-error` with a fixed detail; the backend served both as 502.

### Changed

- Bundle Rebrew 6.143.0 (was 6.122.1). This raises the Rebrew floor to 6.143.0. `pyproject.toml` and `uv.lock` name its tag archive by SHA-256, and the CI source clone pins the matching tag and commit (`tools/ci_clone_rebrew.sh`). Rebrew 6.143.0 declares the same dependencies as 6.122.1.

### Fixed

- D-engines10-716. In live mode `/api/health` `db.unreadable` lists the failed targets' names, as `docs/REFERENCE.md` states; it listed `rebrew-project.toml` once per failed target. `/api/targets` `unreadable` rows are unchanged: in live mode each row's `file` is the project file and `target` the failed target, which the `unreadable_documents` docstring now says.

- D-engines16-901. `recoverage ops serve` with a malformed `REBREW_OTLP_ALLOW_HTTP` value (such as `flase`) prints Rebrew's "is not a boolean" message and exits 2; it said "plain http needs REBREW_OTLP_ALLOW_HTTP=1" about a variable that was set. A `RECOVERAGE_OTLP_ENDPOINT` with an unclosed IPv6 bracket (`http://[::1:4318`) exits 2 with "must be an http(s) URL without credentials" instead of a traceback.

## [10.0.2] - 2026-12-09

### Changed

- Bundle Rebrew 6.122.1 (was 6.122.0). This raises the Rebrew floor to 6.122.1. `pyproject.toml` and `uv.lock` name its tag archive by SHA-256, and the CI source clone pins the matching tag and commit (`tools/ci_clone_rebrew.sh`). Rebrew 6.122.1's one change hands `REBREW_RECOMPILE_INSECURE_CLUSTER_HOST` to a compiling `rebrew ops serve` child; its dependencies are those of 6.122.0.

## [10.0.1] - 2026-12-09

### Changed

- Bundle Rebrew 6.122.0 (was 6.116.0). This raises the Rebrew floor to 6.122.0. The release ships no wheel, so `pyproject.toml` and `uv.lock` name its tag archive by SHA-256, and the CI source clone pins the matching tag and commit (`tools/ci_clone_rebrew.sh`). Rebrew's `ops serve` access line now names a request for an unknown op `unknown` instead of the path the caller sent.
- Every source build installs its build dependencies by hash (`tool.uv` `require-build-hashes`). This package builds from the hashed setuptools 84.2.1 wheel URL in `[build-system] requires` (and `build-constraints.txt` now carries its hashes). Rebrew's archive and zstandard (no cp315 wheel) build against setuptools, cffi and packaging pinned in `uv.lock` through the new default `build` dependency group. uv resolves Rebrew from a copy of its metadata in `[[tool.uv.dependency-metadata]]`, and a test compares that copy with the installed release.
- `recoverage ops serve` with a plain `http://` `RECOVERAGE_OTLP_ENDPOINT` on a host other than `localhost`, `127.0.0.1` or `::1` (such as `http://otelcol:4318`) exits 2 with "must use https for a host other than this machine; plain http needs REBREW_OTLP_ALLOW_HTTP=1". Since Rebrew 6.117.0 `rebrew.telemetry.configure` refuses such an endpoint unless `REBREW_OTLP_ALLOW_HTTP=1` is set, and the refusal said the URL was not an http(s) URL. Set `REBREW_OTLP_ALLOW_HTTP=1` for an in-cluster collector on plain http; `docs/REFERENCE.md` and `.env.example` say so.
- In live mode, the `/api/health` freshness stamp and size and Potato Mode's footer stamp read each loaded target's inputs through Rebrew's public `rebrew.coverage.project.coverage_inputs`, computed once per live view. They read `ProjectCoverageView.input_stats`, which Rebrew 6.117.0 removed, so on a newer Rebrew `/api/health` answered 500.

## [10.0.0] - 2026-12-07

### Breaking

- `summary` in `/api/targets/<target>/stats`, `/data` and the ops `coverage_map`/`coverage_gate` `stats` holds the `.text` figures only. It also carried one entry per non-`.text` section under the section's name, and a section named like a summary key (`coveredBytes`, `textSize`) replaced that figure with an object: `/stats` served it and Potato Mode answered 500. Read a section's figures from `sections[<name>]`.
- `RECOVERAGE_TOKEN`, `serve --token` and `server.configure_security(auth_token=...)` refuse a token shorter than 32 bytes (exit 2 at startup, the token not echoed), the floor `RECOVERAGE_OPS_TOKEN` already had. The failed-token throttle answers 429 but still checks every guess, so the token's length is what bounds guessing on a remote bind.
- The module names `recoverage.server.CORS_ENABLED`, `CORS_ALLOWED_ORIGINS`, `ALLOWED_HOSTS` and `_AUTH_TOKEN` are removed. A write to them reconfigured the server without the origin normalization and token validation `server.configure_security` applies. Configure a mounted app with `server.configure_security(...)`; read the policy with `server.cors_enabled()`, `server.cors_allowed_origins()` and `server.allowed_hosts()`. No other relumea repository, rebrew or resembl uses them.
- A cell whose `functions` name a function row with `markerType = "LIBRARY"` is served as state `library` on `/api/targets/<target>/data` and in Potato Mode, and `/data` `section_cell_stats` and `/stats` `sections` count it under a new `library` key instead of its verdict's bucket. Rebrew 6.116.0 writes no `library` cell state, so the LIBRARY pill, legend row and colour matched nothing. The ops `coverage_map` cells and buckets keep the state Rebrew stores.

### Changed

- Bundle Rebrew 6.116.0 (was 6.101.0). This raises the Rebrew floor to 6.116.0.
- `recoverage backup` archives the `coverage-*.toml` documents only and names the project paths it left out (`metadata.paths` `originalDll` and `sourceRoot`; `Left out` lines on stderr, `left_out` in `--json`). It refused every real `rebrew coverage export`, which always writes `sourceRoot`, and archived a binary from the snapshot directory that the server, which resolves `originalDll` against the project, never served. Back the binary and the sources up through the project.

### Fixed

- On Windows, a project path in a refusal or failure reason is written with `/` (`src/fn.c:2`), as on every other platform. The ops 400 for a source the person can correct named `src\fn.c:2`, and the dashboard's unreadable-target reasons kept Windows separators the same way.
- The ops `coverage_gate`, `coverage_export` and `coverage_map` answer 400 `invalid-request` "a source cannot be read for coverage: <file>:<line>: ..." when the target's live coverage fails on a source Rebrew refuses (a metadata tag in a comment, a malformed address anchor), as Rebrew's own `project_report` does. They answered 500 `engine-error`, which the backend served as 502, an outage, for a source the person can correct.
- The cross-process backup/restore lock is exclusive again. The holder removed the lock file after releasing it, so a `recoverage restore` already waiting on the old file and a new `recoverage backup` that created a fresh one both ran at once. The holder now removes the file while it still holds the lock, and a waiter that acquires a removed file opens the path again.
- `POST /api/regen` answers 429 "regeneration already running" with `retry_after` when another recoverage process (a `recoverage regen` cron job) holds the project's regen lock. It answered 400 "This dashboard serves read-only portable snapshots.", the refusal meant for `RECOVERAGE_SNAPSHOTS`.
- Potato Mode draws the active section tab and the active filter pill in bold again. Since 8.10.0 they printed the literal text `<b>.text</b>` and `<b>All</b>`.
- Potato Mode reads a function's C source and its row documentation from the project root (`rebrew-project.toml`'s directory), as the API and `/files/<target>/source/` do. A server started from a project subdirectory showed no C source in Potato while `/files` served the file.
- `RECOVERAGE_TOKEN` and `serve --token` refuse a token holding any of `; , " \ + & # %` at startup (exit 2, the token not echoed). A `;` ended the auth cookie, so the browser was logged in for one page and got 401 on every request after it, and a `+` (common in `openssl rand -base64` output) or `& # %` broke the `?token=` share link. `RECOVERAGE_OPS_TOKEN` travels only in a bearer header and is unchanged.
- A portable coverage document the server cannot read is reported as `cannot read (<reason>)` without its absolute path. `/api/targets` `unreadable[].error` and Potato's 503 and no-data pages served the full `OSError` text, which names the file's absolute path, to any reader; the server log still names it.
- The Markdown export (`recoverage export --format md` and the ops `coverage_export` `md` format) escapes a backslash as well as a pipe. A section or target name holding `\|` was written as `\\|`, which a GFM reader takes as an escaped backslash and a cell break, shifting the row one column.
- `/api/health` answers `degraded` for a connection refused at the connection cap only for 60 seconds after the refusal. The lifetime `connections.refused` count was the test, so one burst at the cap left the probe `degraded` until the server restarted. `connections.refused` still reports the lifetime count.
- The dashboard's detail panel shows "IAT thunk (not reversible)" and "Exported function" again. The server sends Rebrew's `is_thunk`/`is_export` as `0`/`1` and the panel only showed the rows for `true`, so neither ever rendered; Potato Mode showed them.
- Running the test suite (even `pytest --collect-only`) from a directory other than the checkout no longer deletes the `coverage-*.toml` documents in that directory's `db/`. The suite writes its synthetic documents to the checkout's own gitignored `db/`.
- The per-snapshot index memo is sized for every index the server builds. The function and global name indices were left out of its bound, so after a name lookup the memo could not hold two snapshots' indices and a superseding build evicted the ones a request was still reading, which were then rebuilt.
- `recoverage backup` refuses a symlinked `coverage-*.toml` before reading it, and refuses one that is not a regular file (a FIFO or device) or that holds more than the 1 GiB member limit. The document was read in full first, so a link to `/dev/zero` read until memory ran out and a FIFO blocked the backup.
- A project file under `/src/`, `/original/` or `/files/` has the same Content-Type whether or not it is compressed. Uncompressed answers (a file under 1 KiB, a Range request, a client with no shared encoding, every `.svg`) took the host's guess, so a project `.html` was sent as `text/html` and an `.svg` as `image/svg+xml`; they are `text/plain` now, as the compressed answer already was. The sandboxed Content-Security-Policy on those paths was already in place.
- `recoverage export --help` says CSV rows end in a line feed on every platform, which is what the export writes; it said they end with the platform's line ending.
- The dashboard's list of unreadable targets names each row's target and keys rows by file and target. In live mode every row's `file` is `rebrew-project.toml`, so two failing targets gave two rows with one key and no target name.
- The detail panel's status chip draws `NEAR_MATCHING`, the status the server sends for a near match, in the near-match colour the map, the filter pills and Potato use; it was drawn in the muted ink.
- The Data Inspector says why it has no readings: "Loading…" while the original binary downloads, the load failure after it failed, and the out-of-range message for a slice outside the file, as the bytes pane does. It said "(uninitialized data: no bytes in the file)" in every case, so a `.data` block read as `.bss` for the whole load.
- Test suite: the event-stream watcher tests wait on the events they assert instead of sleeping or polling a 2 s deadline, and the `ops serve` tests bind port 0 and read the port the server prints instead of picking a free port another process could take first.
- `recoverage backup` of a coverage directory that does not exist is refused without creating it. The refusal left an empty directory behind, which the next `recoverage serve` with the same mistyped `RECOVERAGE_SNAPSHOTS` accepted and served as a project with no targets.
- A backup retried in the same instant as the one before it (`coverage-<stamp>-2.tar`) counts as the newer archive. Archives were ordered by name, where `-` sorts before `.` and `-10` before `-2`, so `check-backup` verified the older archive and the prune deleted the retry first.
- Test suite: the event-stream cap test opens real `/api/events` streams instead of copying the handler's check, the silent-peer test watches the server's own handler thread instead of the process-wide thread count, and a regen-lock test that exercised only the test's own lock use is removed.
- `serve --bind ::` and `recoverage open` with that bind open `http://[::1]:<port>`, which an IPv6 wildcard listener always answers. They opened `http://127.0.0.1:<port>`, which reaches an IPv6 listener only where the host maps IPv4 onto IPv6 sockets; under `IPV6_V6ONLY` (the BSD default) the opener never fired and `open` showed a dead tab.
- Test suite: the `/bytes` bad-offset cases check the 400 and 422 statuses they list; the expected status shadowed the response status, so the assertion compared the reply with itself.
- Test suite: the browser tests that drive the coverage map from the keyboard find it by its `region` role, and the parent-function test clicks the "Jump the map to …" button the panel draws; they looked for an `application` role and a link that the dashboard no longer renders, so `make test-browser` failed them.

## [9.6.1] - 2026-12-02

9.6.0 was committed (`26f502d`) but never tagged or published; its changes ship in this release.

### Changed

- Bundle Rebrew 6.101.0. The coverage ops stage their snapshots with Rebrew's retained staging, which since Rebrew 6.97.0 refuses a manifest naming a path under `.rebrew/` (400 `invalid-request`): engine state is never staged from a request. Rebrew 6.99.0 imports its op registry on Windows again, so `recoverage ops serve` can start there; 6.97.0 failed with `No module named 'resource'`. This raises the Rebrew floor to 6.101.0.
- Every CI `uv sync`, `make setup` and `make test-browser` retry a failed sync twice, after 5 s and then 10 s (`.github/actions/uv-sync/uv_sync.sh`). uv reads a release-URL wheel's metadata (python-flirt, the rebrew wheel) with a suffix range request, which GitHub's release storage answers `501 Unsupported client range` with an XHTML page; now and then the bytes uv reads start with that page ("unexpected header (actual: 0x783f3c0a)") and the sync failed without a retry. The lock's hashes still refuse a wrong artifact on every attempt.
- The retried sync is the only uv call that checks the lock. Make targets, CI steps and `package.json` run `uv run --frozen --extra dev` (`$(UV_RUN)`) and `make python-sbom` runs `uv export --frozen`: they read uv.lock as it is and touch no network once the environment is synced. A `--locked` run re-checked the lock on every call, revalidating the rebrew wheel and both python-flirt artifacts, and one such check failed resembl's Code Coverage workflow (run 46577099815) after its retried sync had passed. Each CI job still syncs `--locked` through the uv-sync action before it runs anything, and `make all` now runs `make setup` first, so a pyproject.toml edit that skipped `uv lock` still fails.

### Fixed

- Correct the 9.5.1 notes, which said only that it upgraded dependencies and followed Rebrew's coverage package layout. 9.5.1 also moved the bundled Rebrew from 6.76.0 to 6.92.0 and raised the Rebrew floor to 6.92.0. Rebrew 6.77.0 to 6.92.0 carry 18 breaking entries across ten releases, 6.80.0 among them (Rebrew's changelog has the details), so 9.5.1 runs beside a Rebrew engine of 6.92.0 or later, not beside 6.76.0. The 9.5.1 section is left as published.

## [9.5.5] - 2026-12-01

### Fixed

- Bundle Rebrew 6.96.4, which removes the worker-wide decomp.me upload ledger. This raises the Rebrew floor to 6.96.4.

## [9.5.4] - 2026-12-01

### Fixed

- Bundle Rebrew 6.96.2: a project inventory's decorated name, a compressed FLIRT signature and an imported project's `jobs` can no longer make the shared worker allocate or start work without bound. This raises the Rebrew floor to 6.96.2.

## [9.5.3] - 2026-12-01

### Fixed

- Bundle Rebrew 6.96.1 so file identity checks accept unchanged binaries on Windows. This raises the Rebrew floor to 6.96.1.

## [9.5.2] - 2026-12-01

### Changed

- Bundle Rebrew 6.96.0 for shared-worker parser and compile-accounting fixes. Keep coverage plans compatible with the existing dispatch contract.

### Security

- Require Rebrew's built-in address-comment pattern when coverage operations read a project directly in a shared worker. (D-engines8-010)

## [9.5.1] - 2026-11-28

- Upgrade the frontend and Python dependencies and follow the current Rebrew coverage package layout.

## [9.5.0] - 2026-11-24

### Changed

- `recoverage.coverage_export` with `format: "decomp.dev"` builds the report in memory with `rebrew.report.decomp_dev_report` instead of having Rebrew write it, with two fsyncs, to a temporary directory and reading it back; the body is the same bytes. It needs the bundled Rebrew at 6.76.0 or later, the first release with `decomp_dev_report`, so it lands with that pin.
- The bundled Rebrew is now 6.76.0 (was 6.72.1). Rebrew 6.73.0 to 6.76.0 change Rebrew's own dispatch schema and make its coverage reads cheaper (Rebrew's changelog has the details); Recoverage's dispatch schema is unchanged. The wheel pin and its hash in `pyproject.toml`, `uv.lock`, the CI source clone (`tools/ci_clone_rebrew.sh`) and the Makefile's `REBREW_FLOOR` moved together.

## [9.4.1] - 2026-11-24

### Changed

- The bundled Rebrew is now 6.72.1 (was 6.72.0). Rebrew 6.72.1 is a patch release with the same dispatch schema: a read of a project's metadata skips a function record whose source's address anchor names another function and answers for the rest, where 6.72.0 refused the whole read, and a re-analysis repairs such records (Rebrew's changelog has the details). The wheel pin and its hash in `pyproject.toml`, `uv.lock`, the CI source clone (`tools/ci_clone_rebrew.sh`) and the Makefile's `REBREW_FLOOR` moved together.

## [9.4.0] - 2026-11-23

### Changed

- The bundled Rebrew is now 6.72.0 (was 6.71.0). The wheel pin and its hash in `pyproject.toml`, `uv.lock`, the CI source clone (`tools/ci_clone_rebrew.sh`) and the Makefile's `REBREW_FLOOR` moved together.

### Fixed

- The live-reload DB watcher logged an ERROR with a traceback on every poll that failed, for as long as it kept failing: a dashboard whose workspace was missing or whose coverage directory could not be read logged the same traceback every poll interval while a client was connected. It now logs the cause once when polls start failing (`db_watcher_iteration_failed`, traceback included) and again only when the cause changes, and logs `db_watcher_recovered` (INFO) once when a poll succeeds again. `recoverage serve` now stops the watcher it started when it returns; it left the thread running in the process that called it.

## [9.3.0] - 2026-11-22

### Changed

- The bundled Rebrew is now 6.71.0 (was 6.68.0), the first release whose `rebrew.ops.OpsServer` documents `request_stop()` and `drain(timeout)`, which `recoverage ops serve` now stops through. The wheel pin and its hash in `pyproject.toml`, `uv.lock`, the CI source clone (`tools/ci_clone_rebrew.sh`) and the Makefile's `REBREW_FLOOR` moved together. A Recoverage of this release does not stop `ops serve` gracefully with an older Rebrew, whose server has no `request_stop`.

### Fixed

- `recoverage ops serve` drained Rebrew's op server on SIGTERM through its undocumented `idle`, `draining` and `active`, a copy of `rebrew ops serve`'s own drain, so a Rebrew change to them would break the graceful stop with no contract saying so. It now stops through `rebrew.ops.OpsServer.request_stop()` and `drain(timeout)`, which Rebrew documents for engines in its docs/PYTHON_API.md, and exports spans through `rebrew.telemetry.configure`, documented there too; `ops.DRAIN_TIMEOUT_SECONDS` (30 s) names the wait. `tests/test_ops_serve.py` holds a call in flight across SIGTERM: it is answered 200 and the process exits 0. Needs Rebrew 6.71.0, which adds the two methods.

## [9.2.0] - 2026-11-22

### Changed

- The bundled Rebrew is now 6.68.0 (was 6.60.0), the first release whose `rebrew.ops.OpsServer` takes the op table it serves (`ops` and `answer`), which `recoverage ops serve` now passes. The wheel pin and its hash in `pyproject.toml`, `uv.lock`, the CI source clone (`tools/ci_clone_rebrew.sh`) and the Makefile's `REBREW_FLOOR` moved together. A Recoverage of this release does not start `ops serve` with an older Rebrew, and the replicated-project fixtures still read in live mode under it.

### Fixed

- `recoverage ops serve` served its ops by rebinding `rebrew.ops.dispatch` at run time inside Rebrew's op server, whose routes, metrics and span names follow Rebrew's own op table: every recoverage op metered as `op="/unknown"` on `/metrics`, a GET on a recoverage op answered 404 `unknown-op` instead of 405 `Allow: POST`, and a GET on a Rebrew op (`/rebrew.verify_function`) answered 405 naming a route this server does not serve. The server is now given recoverage's op table and dispatch through `rebrew.ops.OpsServer`'s documented `ops` and `answer`, so each op meters under its own name, a GET on one answers 405, a GET on a Rebrew op 404, and a refused POST (401) is traced under its op's span name instead of `POST /unknown`. Needs Rebrew 6.68.0, which adds those parameters.

## [9.1.0] - 2026-11-19

### Changed

- The bundled Rebrew is now 6.60.0 (was 6.45.1). Rebrew 6.59.0 wrote `content_sha256` into every record of a replicated project's journal and replication state (`read_backends`/`write_backends`) and Rebrew 6.45.1 refused each such record (`invalid metadata replication record`), so once a newer Rebrew had written to a replicated project, live mode listed every target as unreadable. Rebrew 6.60.0 writes that state as `format = 2` and still reads format 1, with or without `content_sha256`. The wheel pin, its hash in `uv.lock` and the CI source clone (`tools/ci_clone_rebrew.sh`) moved together. `tests/fixtures/replication` holds a project replicated by Rebrew 6.45.1, 6.59.0 and 6.60.0; the suite reads each in live mode and fails when a pin writes another replication format or record layout.

  A deployment rolls this Recoverage and the Rebrew engine together, to Rebrew 6.60.0 or later. A metadata write through Recoverage (Potato mode) into a replicated project rewrites its state as format 2, which a Rebrew before 6.60.0 refuses (`invalid metadata replication state`); a Recoverage before this release refuses a store Rebrew 6.60.0 wrote the same way.

### Fixed

- `recoverage.coverage_plan` follows the backend's dispatch contract: `files` and `rebrew_target` are required fields, and `coverage_input`, `coverage_input_digest` and `verification_records`, which the plan never read, are refused as unknown fields (`invalid-request`). The contract test now holds every request type's fields and required fields equal to the contract's, not only a superset.

- A live project's `/api/targets` `unreadable[].error` and the ops refusals no longer name absolute paths: Rebrew's reasons (`FAKEDLL: target binary missing: /home/<user>/<project>/FAKEDLL.dll`, the `OSError` of an unreadable source tree) are written relative to the project (`FAKEDLL: target binary missing: FAKEDLL.dll`), and an ops refusal names a path under `--workspace` relative to the workspace. Every ops refusal detail is one line of at most 400 characters (`ops.DETAIL_MAX_CHARS`); the cap now applies to the whole `unknown op: <name>` detail, not to the name alone. The worker log keeps the unscrubbed detail.

## [9.0.0] - 2026-11-16

### Breaking

- A retained request whose stored object is missing or no longer hashes to its key (a lost, corrupt or substituted filestore object, the target binary included) is refused 500 `engine-error`, was 400 `invalid-request`: Rebrew 6.45.1 classifies it as the worker's storage, not the request. A caller that branched on the 400 now meets a server error; `docs/UPGRADING.md` has the before and after.

### Changed

- The coverage ops accept a request body of up to 16 MiB (was 1 MiB), the `max_request_bytes` the backend's dispatch contract publishes and the bound rebrew's HTTP intake already applied. A retained request carries one manifest entry, one readset entry and one verification record per staged file, so a target with a few thousand files was refused 413 before any staging. The test copy of the contract (`tests/fixtures/dispatch/recoverage.schema.json`) is the backend's current one, and the suite now holds the served ops, their request fields, the bound and the gate and export replies against it.

- The bundled Rebrew is now 6.45.1 (was 6.38.0), and the floor rises with it: the retained ops stage their snapshot through the API Rebrew documents for engines that serve retained requests (`rebrew.ops.RetainedFile`, `WorkerConfig`, `retained_target_snapshot`, refusals as `rebrew.errors.OpsError`), which Rebrew 6.38.0 does not have. Rebrew 6.45.1 no longer has the `FlagSearchFile` type the ops built their manifest from, so with it every retained call answered 500 "retained snapshots require the pinned rebrew worker". The extra `confined_snapshot_config` pass after staging is gone: staging already refuses config paths that leave the snapshot. The public wheel pin, its hash in `uv.lock` and the CI source clone (`tools/ci_clone_rebrew.sh`) moved together.

### Fixed

- `recoverage ops serve` configures its log: stderr in the dashboard's format, at `RECOVERAGE_LOG_LEVEL` (default `INFO`). The server installed no handler, so rebrew's per-request access lines (request id, op, status, elapsed time, trace id) and the "client disconnected" line of a caller that hung up were dropped, and every warning (a rejected token, a busy worker, rebrew's catalog warnings) reached stderr bare, with no time, level or logger. `ops call` is unchanged.

- The op worker logs every 5xx refusal once: an engine failure as before (`ops_failed`, with its traceback), and a refusal raised without an exception (an unreadable coverage document, a refusal rebrew's retained staging answers 500) as an ERROR line naming the op, status and detail (`ops_refused`). Those were answered with no log line at all, so the operator had only the detail the caller saw.

- An op request that spells a JSON key twice, at any depth, is refused 400 `invalid-request` naming the key. The decoder silently kept the last copy, so the field the worker acted on depended on the parser; rebrew's own ops already refuse it.

## [8.16.0] - 2026-11-15

### Changed

- The bundled Rebrew is now 6.38.0 (was 6.37.0). The public wheel pin, its hash in `uv.lock` and the CI source clone (`tools/ci_clone_rebrew.sh`) moved together.

## [8.15.0] - 2026-11-13

### Changed

- The bundled Rebrew is now 6.37.0 (was 6.32.1). The public wheel pin, its hash in `uv.lock` and the CI source clone (`tools/ci_clone_rebrew.sh`) moved together.

- The retained coverage ops (`recoverage.coverage_plan`, `coverage_map`, `coverage_gate`, `coverage_export`) serve a target whose `rebrew-project.toml` keeps its function metadata in SQLite, which is how a fresh Rebrew analysis now captures it. Such a request stages `rebrew-metadata.sqlite3` in place of `rebrew-functions.toml`, and reports the same exact matches, verified bytes, gate verdict and decomp.dev measures as the same target with TOML metadata. Rebrew 6.32.1 refused every retained target whose config did not select TOML metadata ("retained target requires its inventory and TOML function metadata"). A retained request whose file set also carries the registry its config does not read (`rebrew-functions.toml` under SQLite, `rebrew-metadata.sqlite3` under TOML) is now refused with `invalid-request`, since the staged file would never be read.

- `recoverage.coverage_plan` takes its `config` and `source_paths` from Rebrew's public `rebrew.coverage_input_contract.plan_coverage_config` instead of rebuilding them from 19 `ProjectConfig` attributes, and the dashboard reads the cell-state vocabulary from the public `rebrew.coverage_db.KNOWN_CELL_STATES` instead of the private `_KNOWN_CELL_STATES`. The reply is unchanged. Both names need Rebrew 6.37.0 (unreleased), the `REBREW_FLOOR` this branch already waits for.

### Fixed

- The function detail (`/api/targets/<target>/functions/<va>` and the batch lookup) and Potato Mode show a function row's `note` and `blocker` when the project keeps its Rebrew metadata in SQLite (`[metadata] backend = "sqlite"` in `rebrew-project.toml`). The dashboard read the row only when `rebrew-functions.toml` existed as a file, so a SQLite project showed no stored documentation. The row is now read through Rebrew's metadata API, which follows the backend the project config selects.

## [8.14.0] - 2026-11-13

### Fixed

- Correct the installation example to use a published wheel, clarify Potato Mode's embedded stylesheet, and preserve the upgrade guide's before-and-after example. Documentation also identifies tags without release assets.

## [8.13.1] - 2026-11-13

### Fixed

- Install the pinned Bun runtime in every CI test job so dashboard regression tests run on Linux, macOS and Windows.

## [8.13.0] - 2026-11-13

### Fixed

- A retained-snapshot op on Windows answers `invalid-request` with "retained snapshot operations are not supported on Windows: the pinned rebrew refuses every project path that holds a backslash", instead of the unnamed "retained project configuration contains an unsupported path". Cause: `rebrew.coverage_input_contract.confined_snapshot_config` rejects any path whose text holds a backslash (`"\\" in str(candidate)`), which is every Windows path; the managed scope is glibc linux x86_64 (`pyproject.toml`, `[tool.uv]`). The 15 test cases that need a retained snapshot accepted (9 in `test_ops_retained`, 2 in `test_ops_serve`, 4 in `test_coverage_input`) are skipped on Windows with that reason; a new test checks the refusal and its message on every platform. Evidence: CI run 42755913889, job `test (windows-latest, 3.15.2)`.
- The backup-retention fuzz test treats a filename the filesystem cannot represent as a vacuous round (`EILSEQ` on APFS for a surrogate-escaped byte, `EINVAL` on NTFS for a reserved character), not a failure; any other `OSError` still fails. Linux filesystems accept the name, so the case keeps running there. Evidence: the same run, jobs `test (macos-latest, 3.15.2)` and `test (windows-latest, 3.15.2)`.
- The root help's first and `stats` example comments are two characters shorter ("start the dashboard on :8001", "coverage per section (table)"): at 79 columns the first line wrapped on the Windows runner and `test_the_root_help_examples_line_up_inside_80_columns` failed there.

## [8.12.0] - 2026-11-12

### Changed

- Every dependency is at its newest release. The bundled Rebrew is 6.32.1 (was 6.30.0 in 8.11.0; `pyproject.toml`, `uv.lock`, the CI clone pin, `REBREW_FLOOR` and the supply-chain test pins). It carries Rebrew's toolchain mirror pins, the corrected `doctor` download hints, the reply-size caps that now stream, and the Detect It Easy backend that takes the compiler family from a real scan; recoverage uses none of the Python names 6.31.0 to 6.32.1 removed or changed (`rebrew.decompiler.kuna_spec_dir`, `rebrew.wibo.close_response`, `rebrew.compiler.toolchain_data.SOURCES`). `uv lock --upgrade` also moves click 8.5.1, typer 0.29.1, tree-sitter 0.26.1, playwright 1.65.0, ruff 0.17.4 and their trees (pyee dropped out); `bun update --latest` moves the web build's direct packages to their latest releases.

### Fixed

- Backup verification bounds PAX and GNU extension metadata before the tar reader expands it, using the existing per-member ceiling.

- A code pane clears its earlier highlighting failure notice when a later selection successfully loads the highlighter, so restored syntax colours no longer appear beside an obsolete error.

- Backup verification applies the existing 1 GiB per-member limit to `manifest.json` before reading it, preventing metadata from bypassing the allocation bound. The manifest remains outside the aggregate payload budget.

- Backup verification and restore report malformed manifest member names through their normal error envelope instead of raising a bare TypeError for JSON arrays or objects. Refused restores leave destination files untouched, including with `--force`.

- Correct the restore reference: publication is per file, failed rollback can require manual recovery, and verified archive members can include original binaries as well as coverage documents.
- Correct the recovery guide: missing or hash-mismatched retained objects refuse an ops call rather than silently producing empty coverage.
- Name the existing token-gate exemptions in the operator reference: CORS preflights and GET/HEAD of the two packaged fonts; data requests remain authenticated.
- Align restore command help and the installed man page with per-file publication, possible manual rollback recovery and verified non-coverage archive members.
- Backup and restore now attempt directory fsync correctly on POSIX, using the native descriptor instead of trying to wrap a directory as a normal file. Directory sync remains best effort with failures logged; Windows still does not attempt it.

- Reload now discards already decoded stats replies and errors from the retired build, keeping the stats strip clear until the new build answers.
- Switching a target or build no longer exposes the previous binary bytes during the frame before the download effect resets its state. The bytes pane waits for the binary belonging to the current path and build.

- The HTTP listener exposes an empty request body when neither `Content-Length` nor `Transfer-Encoding` is present, so body readers no longer wait for socket EOF and fail on the deadline for a header-only request.

- A live-reload reconnect clears its own disconnect notice while preserving a newer regeneration failure or progress message.

- Delayed coverage replies cannot restore a previous build's cells or error state after reload, even when their response was decoded before cancellation.

- Returning to a target after another target's binary download fails or is cancelled loads its bytes again instead of keeping an empty byte pane under a stale cache marker.

- Dashboard JSON reads reject null, scalar and array success bodies with the operation and request ID. A null error body falls back to the HTTP status and request ID instead of throwing while rendering the refusal.
- A coverage section named `__proto__` remains visible after data loads and reloads instead of disappearing from the section list. Cached cells still survive partial section loads.
- Batch lookup accepts only a single `chunked` transfer coding, matched case-insensitively. Unsupported or malformed transfer-encoding headers are rejected with 400 and a closed connection before reading the body.

- Dashboard reads keep their 30-second deadline when a component supplies cancellation, so stalled map, stats and detail requests stop waiting and show their failure.
- Batch lookup rejects a body shorter than its declared Content-Length with 400 and closes the connection, even when the received prefix is valid JSON.

- A coverage document whose cell runs past the end of its section (`end > size`, offsets into the section as Rebrew's grid writes them) is refused as unreadable. 8.11.0 checked only the cell's length, so a cell written as an address (offset plus the section's va) was read, and `ops.py`, which adds the section's va to every cell, looked at bytes outside the section. The test documents that wrote cells as addresses now write offsets.
- A retained-snapshot op on Windows answers `invalid-request` with "retained snapshot operations are not supported on Windows: the pinned rebrew refuses every project path that holds a backslash", instead of the unnamed "retained project configuration contains an unsupported path". Cause: `rebrew.coverage_input_contract.confined_snapshot_config` rejects any path whose text holds a backslash (`"\\" in str(candidate)`), which is every Windows path; the managed scope is glibc linux x86_64 (`pyproject.toml`, `[tool.uv]`). The 15 test cases that need a retained snapshot accepted (9 in `test_ops_retained`, 2 in `test_ops_serve`, 4 in `test_coverage_input`) are skipped on Windows with that reason; a new test checks the refusal and its message on every platform. Evidence: CI run 42755913889, job `test (windows-latest, 3.15.2)`.
- The backup-retention fuzz test treats a filename the filesystem cannot represent as a vacuous round (`EILSEQ` on APFS for a surrogate-escaped byte, `EINVAL` on NTFS for a reserved character), not a failure; any other `OSError` still fails. Linux filesystems accept the name, so the case keeps running there. Evidence: the same run, jobs `test (macos-latest, 3.15.2)` and `test (windows-latest, 3.15.2)`.
- The root help's first and `stats` example comments are two characters shorter ("start the dashboard on :8001", "coverage per section (table)"): at 79 columns the first line wrapped on the Windows runner and `test_the_root_help_examples_line_up_inside_80_columns` failed there.

## [8.11.0] - 2026-11-10

### Changed

- The bundled Rebrew is 6.30.0 (was 6.24.0; `pyproject.toml`, `uv.lock`, the CI clone pin and `REBREW_FLOOR`). It stops Rebrew's `coverage_inputs` from scanning a retained target's absent `src/shared`, which logged "skipping unreadable source directory" on every coverage op in production (about 218 lines a day). Rebrew 6.26.0 removed `coverage_input_contract.plan_coverage_config`, so `recoverage.coverage_plan` now builds the `config` and `source_paths` members of its reply itself from Rebrew's config and source walkers; the reply is unchanged.

### Fixed

- A coverage document with a cell longer than its section (`start < 0`, `end < start` or `end - start > size`; `end` is exclusive) is refused as unreadable (503 on its routes) instead of being folded into every snapshot. Rebrew reads the row without a bound check, and since 6.30.0 no longer overflows on an absurd value, so the check is recoverage's own.

## [8.10.0] - 2026-11-09

### Added

- `recoverage ops serve --otlp-endpoint` (or `RECOVERAGE_OTLP_ENDPOINT`, an
  `http(s)` URL without credentials) exports one OTLP/HTTP server span per
  request, `service.name=relumea-recoverage`, named `POST /<op>` (`POST /unknown`
  for a refusal before dispatch or an unknown op) and continuing the caller's
  `traceparent`. An invalid endpoint stops the server before it binds. Export is
  off when the variable is unset.
- `recoverage restore-drill` proves a backup archive restores into a fresh
  drill directory and that the restored set is readable, without touching
  the live snapshot directory or needing a `RECOVERAGE_SNAPSHOTS` selection.
  It refuses a drill directory that already holds files.
- `recoverage.RecoError` and `recoverage.app` are importable from the
  package root, alongside `recoverage.webapp.RecoError`, so a library
  consumer's catch and WSGI mount need not name a submodule.
- `recoverage verify-backups` verifies every stamped archive in a backup
  directory, not only the newest one `check-backup` reads back, and exits 1
  naming the first archive that fails. It writes nothing and needs no
  `RECOVERAGE_SNAPSHOTS` selection.
- `recoverage verify` checks a backup archive against its manifest without
  restoring it, and exits 1 naming the member whose size or digest disagrees.
- `recoverage check-backup` refuses when a backup directory holds no fresh
  stamped archive (exits 1 when the directory is missing or its newest
  archive is older than `--max-age-hours`, default 25), and `backup` now
  archives the original binaries and source roots the documents name, flat
  beside the documents, so a restore serves `/asm` and the source pane
  without a second copy.
- `recoverage ops serve` answers the same ops as `ops call` over HTTP, as
  `POST /<op>` on rebrew's ops server (bearer token `RECOVERAGE_OPS_TOKEN` of at
  least 32 bytes, Host allow-list, `--concurrency` bound answered 503 with
  Retry-After, `/health`). `--workspace` is required. A retained request does
  not need its `project_dir` to exist; the snapshots a call builds are written
  under the workspace.
- `recoverage.coverage_plan` and `recoverage.coverage_map` ops, and retained
  inputs on all four ops: a request carries the snapshot's files and binary as
  objects (`key` under `--filestore`, or `url`), the worker stages and checks
  them, and scoring needs the backend's `coverage_input` envelope with its
  digest and verification records. Snapshot requests use the pinned Rebrew
  6.23.1, which carries `retained_target_snapshot` and
  `coverage_input_contract`.
- `recoverage ops call` answers the relumea backend's `recoverage.coverage_gate`
  and `recoverage.coverage_export` ops: one JSON request on stdin, one JSON
  reply on stdout, and a target named by its binary's SHA-256. `--workspace`
  or `RECOVERAGE_OPS_WORKSPACE` confines the request `project_dir`.

### Changed

- Retention prune now verifies the retained edge before deleting any
  archive past 30. A corrupt survivor skips the prune (logged, not raised)
  instead of discarding the recovery point a logical-corruption restore
  would reach for; the freshness monitor surfaces the corruption instead.
- Pin the verified Rebrew release to 6.24.0 (6.23.1 was the first with `retained_target_snapshot`, `coverage_input_contract` and the trusted coverage types the retained ops use; 6.24.0 adds the span exporter `ops serve` uses).
- Dependency ranges now carry an upper bound (`bottle>=0.13,<1`, `rich>=15.0.0,<16`, `capstone>=5.0,<6`, and the like), so a future major of a runtime dependency is not selected silently.
- The sdist normalizer now clears the per-member PAX mtime headers, so two builds of one commit under the same `SOURCE_DATE_EPOCH` produce byte-identical archives.
- A backup destination inside the coverage directory is refused, and a repeat write to an existing archive path is refused rather than overwriting the earlier backup.

### Fixed

- The cross-process regen lock no longer fails on a fresh lockfile on Windows: `msvcrt.locking` refuses to lock a byte past end-of-file, so the Windows arm writes the locked byte and retries, so a first `recoverage regen` locks like a kept one.

### Removed

- `recoverage.status_colors.LIGHT`, the unused light-ground status palette, and the unused entries of `TERMINAL` (`reloc`, `proven`, `library`, `stub`) and `RICH_STYLES` (the `bold <color>` / `<color> bold` aliases); the statuses `TERMINAL` and `RICH_STYLES` still name are unchanged.
- `recoverage.server::parse_ascii_int` and `recoverage.server::strip_sign`, moved to `recoverage.config` (same names, same behaviour); import from `recoverage.config`. `recoverage.server::coverage_pct`, `recoverage.server::pct_1dp` and `recoverage.server::truncate_text` moved the same way to `recoverage.reporting`; import from `recoverage.reporting`.

### Security

- A non-loopback bind with `--allow-remote` now requires `--token` (or `RECOVERAGE_TOKEN`) and exits 1 without one; previously `--allow-remote` alone started an unauthenticated remote server.
- `POST /api/targets/<target>/functions` batch lookup now answers 400 when the JSON body carries any top-level key other than `vas` (`Body has unknown fields` with detail `unknown fields: ...; expected only vas`); previously such keys were silently ignored. Callers sending extra fields must remove them.

## [8.9.0] - 2026-11-04

### Changed

- Pin the verified Rebrew release to 6.16.0.

## [8.8.2] - 2026-11-02

### Changed

- Update Python and browser dependencies, refresh the verified Rebrew release pin, and update development runtimes.

## [8.8.1] - 2026-11-01

### Fixed

- Keep health error counts accurate when a server error is reclassified as another server error.

## [8.8.0] - 2026-11-01

### Changed

- Update the hash-pinned Rebrew runtime to 6.8.0 and align its source provenance.
- Potato Mode builds a section's coverage map once per opened file and reuses
  it for a later block selection. The rendered bytes of that file stay the same.
- A repeat request for an opened source file reuses that file's ETag until its bytes change. The response bytes for an unchanged file stay the same.

### Fixed

- The database watcher does not wait on the SSE poll interval while no
  event-stream client is connected. The first subscriber wakes it. An interval
  already in progress ends when the last client disconnects. Connected clients
  keep the 2 second interval.

## [8.7.1] - 2026-10-27

### Fixed

- `/api/health` reports a portable snapshot directory in `config.source` by
  its basename, not its absolute path. `live project` is unchanged.

## [8.7.0] - 2026-10-27

### Changed

- Defer module-level imports that are not read while a module loads, so the
  CLI starts faster.

## [8.6.0] - 2026-10-25

### Changed

- **Breaking:** Require Python 3.15 or newer; recreate older environments before installing.
- Select Python 3.15.1 for contributor environments and all CI jobs.
- Use the verified Rebrew 6.3.0 release for the matching Python 3.15 runtime.
- On normal GIL CPython 3.15, glibc, linux x86_64, `uv sync` keeps the
  qualified python-flirt 0.10.2+relumea.1 wheel. Other environments use that
  release's sdist. The PyPI 0.10.2 wheels are not selected.

### Fixed

- Reject deeply nested invalid VAs with a bounded diagnostic instead of a server error on Windows.

## [8.5.0] - 2026-10-25

### Changed

- **Breaking:** Require Python 3.14 or newer; upgrade older environments before installing.
- Refresh all locked dependencies to their latest stable releases and use Python 3.14 exception syntax.
- Use Rebrew 6.2.0 for the matching Python 3.14 runtime and dependency refresh.

## [8.4.2] - 2026-10-24

### Changed

- Update the hash-pinned Rebrew wheel and source provenance to 6.0.4, including
  the audited dependency refresh and Guild workflow repairs.

## [8.4.1] - 2026-10-24

### Changed

- Display all coverage status labels in uppercase with underscores, including
  `NEAR_MATCHING`, `PADDING`, `PROBLEM`, and `NO_FUNCTION` in both dashboards.

- Update the hash-pinned Rebrew wheel and source provenance to 6.0.3.

## [8.4.0] - 2026-10-21

### Changed

- Select Python 3.14.8 for contributor environments and the current CI lane.
  Rebrew includes python-flirt 0.10.0, whose PyO3 binding supports Python through
  3.14; retain the Python 3.13 compatibility lane.
- Refresh locked dependencies and the hash-pinned Rebrew wheel to 5.4.0, with
  matching source provenance; update setuptools build constraints and uv tooling.

## [8.3.0] - 2026-10-20

### Changed

- `recoverage schema` declares `type` on every global argument, and the short
  form of `--output` and `--version` as `short`.
- Upgrade the pinned Rebrew wheel and optional source checkout to 5.2.0.

### Fixed

- Share CLI color roles with Brand; render LIBRARY and SIZE_MISMATCH distinctly in both coverage views.

## [8.2.0] - 2026-10-18

### Changed

- Install the hash-pinned public Rebrew 5.1.0 wheel for format-3 function
  metadata and declaration provenance. Normal installs and CI no longer require
  a sibling source checkout; editable upstream development is opt-in.
- Refresh Python dependencies and frontend tools, including TypeScript 7,
  Preact 11, uv 0.13.1 and the source-map-js security fix. The custom search
  combobox uses the text-input role contract. Live-project test fixtures use
  Rebrew's current `module` configuration key.

### Fixed

- Clicking a search result opens its block detail instead of closing the list
  before the selection reaches the map.
- Function details label the identity classification as Kind.

## [8.1.2] - 2026-10-16

### Fixed

- Portable snapshots use the same original binary for downloads, disassembly,
  byte slices and Potato Mode, including when the local project config names
  another binary.
- JSON disassembly uses the binary's declared instruction width, matching the
  text response for 64-bit images.
- Parent-function links accept the hexadecimal addresses emitted by Rebrew as
  well as names from older exports.
- Restore stages every document before publishing and rolls back earlier
  replacements if a later file cannot be restored.
- Portable target names load correctly when the filesystem stores accented
  filenames in decomposed Unicode form.
- An unreadable target reports its own error instead of returning another
  target whose ID differs only in case.
- CLI target selection preserves exact IDs before accepting case aliases, and
  a broken case sibling no longer prevents reading a healthy target explicitly.
- CLI packaging declares the Click dependency used to render JSON errors.
- Section coverage and CI gates include bytes missing from a partial export's
  cell list, so a partially described section cannot report complete coverage.
- Function-list searches accept the same padded and bare hexadecimal addresses
  as Potato Mode.

### Security

- Requests carrying a body close their connection after the response, so unread
  body bytes cannot be interpreted as a subsequent HTTP request.
- Source roots resolving to the project directory itself are refused, including
  `.` and symlinks back to the root, so source routes cannot expose project secrets.

## [8.1.1] - 2026-10-15

### Changed

- NEAR and size mismatch paint in steel blue instead of amber, in the map,
  Potato Mode, and the state ink. NEAR carries the dotted mark so it stays
  distinct from STUB. Syntax strings use the same blue.

## [8.1.0] - 2026-10-15

### Changed

- `recoverage schema` prints a clispec 0.3 document and does not read a
  project. Before a subcommand, `-o`/`--output` selects `auto`, `text`, or
  `json` (`auto` stays text). `--json` still requests JSON on the commands
  that already had it, and on the root. A JSON failure is one stderr line,
  `{"error":{"kind","message","hint"}}`. `stats` and `export` JSON use an
  `{"items","total"}` envelope. A failing `check` still exits 1 with the
  verdict document on stdout. Prefer `RECOVERAGE_TOKEN` over `--token`.

## [8.0.0] - 2026-10-15

### Breaking
- Removed `recoverage.config::db_override`; use `snapshot_override` only for explicit
  offline exports. Normal mode resolves the live project root from the working directory.

- Local coverage reads canonical project inputs through Rebrew's shared live
  reader. Generated coverage files and project `db_dir` settings are unnecessary.
  `RECOVERAGE_DB` is removed; `RECOVERAGE_SNAPSHOTS` explicitly selects portable
  offline exports. `regen` and `serve --regen` refresh live views without writing
  files and refuse portable mode. Backup/restore operate only on explicit exports.
  Preserve old exported history with `rebrew coverage import-history` before
  retiring it. Status history now lives in canonical function metadata.

- Function documentation in both dashboard modes comes only from dedicated
  metadata (`note` and `blocker`). Inline `NOTE`, `BLOCKER`, `ORIGIN`, and
  `SOURCE` comments no longer supply documentation state. `extractDocs` accepts
  stored metadata only; its C-source argument and Potato Mode's private
  `_extract_annotations` reader are removed.

- Rebrew 4.1.0 is the minimum version (was 2.26.0): `rebrew>=4.1.0`. The
  server uses address-only source bindings and canonical format-2 metadata.
  Function and data state lives in the dedicated stores. See
  [UPGRADING.md](docs/UPGRADING.md).

### Fixed
- Keep a fast-loading map and stacked details behind the pending summary until
  it settles, preventing a late summary from shifting the phone layout. A failed
  summary still releases the map with its error shown.
- Open configured target sources and binaries outside the fixed `src/` and
  `original/` trees through target-scoped, project-contained file routes. Encode
  target and filename components once; serve project files under inert CSP.


## [7.0.1] - 2026-10-14

### Fixed

- The CLI help-layout test checks visible columns with forced terminal color
  enabled too. Runtime output and the CLI contract are unchanged.
- The unreadable-document fixture uses an HTML-sensitive filename valid on
  Windows too. Separate refusal-page assertions retain tag and error escaping.

## [7.0.0] - 2026-10-14

### Breaking

- rebrew 2.26.0 is the minimum version (was 2.23.0): `rebrew>=2.26.0`. The
  server imports the annotation parser and the function store from
  `rebrew.metadata`, where 2.26.0 moved them. See
  [UPGRADING.md](docs/UPGRADING.md).

## [6.1.0] - 2026-10-08

### Added

- `GET /api/targets` lists every coverage document that exists and does not
  parse under `unreadable` (`file`, `target`, `error`), and `GET /api/health`
  names them in `db.unreadable` and reports `degraded` while any is broken.

### Changed

- The dashboard spells addresses in lowercase hex (`0x01003e74`), as Potato
  Mode and the disassembly beside them already did; the panel, the map
  ranges and the search list printed `0x01003E74`, and the Original Bytes
  dump is lowercase as well.
- Potato Mode's panel names a block's state the way its legend does
  (`undocumented` for `NONE`, `NEAR` for `NEAR_MATCH`; a problem state keeps
  its own name) and spells its range with eight hex digits, as the dashboard
  does (`0x01001a00 .. 0x01001a40`).
- A coverage map wider than the screen (every section on a phone) says so
  under the map: the card showed no scrollbar until touched, so the visible
  part read as the whole section.
- Refusal messages join the server's reason to its detail with a semicolon:
  "Rate limited: wait before regenerating again; retry after 1.8s" (was a
  second colon).

### Fixed

- A coverage directory whose only document is corrupt read as an empty
  project ("No coverage documents yet"), and a broken document beside good
  ones dropped its target from the picker without a word. The dashboard and
  Potato Mode now name the file and its parse error, and a declared target
  whose document is broken says so instead of asking for a build.
- `stats`, `export` and `check` on a directory where no document parses name
  each file and its error instead of claiming there is no document and
  repeating the rebuild advice. The `--json` error is unchanged.
- `serve` printed "Serving coverage dashboard at ..." and its config block
  before binding the port, so a port another process held read as a
  dashboard that started and then "Failed to start". The banner now prints
  once the listener holds the port, and a conflict prints the failure alone.
- Opening a code pane in the full-screen viewer left keyboard focus on the
  page it had just made inert (the move to Close threw), so Tab and Enter
  reached nothing until the viewer was closed with the mouse or Escape.
- From 1280px wide the detail panel is wide enough for a whole row of the
  Original Bytes dump; at 1440px its ASCII gutter was cut off after one
  character, along with the ends of long disassembly lines.
- A function's blocker is printed once, in its Blocker row, in the dashboard
  and in Potato Mode; the Annotations row under it repeated the same
  `// BLOCKER:` line. The dashboard's Annotations row also dropped the
  `// FUNCTION:`, `// STATUS:`, `// SIZE:`, `// CFLAGS:` and `// SYMBOL:`
  lines that repeat the rows above it, and Potato Mode now lists
  `// ORIGIN:`, so both show the same annotations.
- On a phone the detail panel's copy buttons start under the title instead
  of hanging off its right edge.
- A finished regenerate, or a jump that found no block, floats its notice at
  the foot of the window instead of pushing the map down and pulling it back
  up four seconds later.
- With the syntax highlighter unreachable, only panes that hold code say so;
  every placeholder and error line carried the same note. A disabled Copy or
  Open now says the pane holds no code (or the block no bytes) instead of
  "Select a block first" beside a selected block.
- `serve`, `config`, `open`, `export`, `check` and `backup` help read as
  even paragraphs; a line that carried bold markup rendered short, and
  sentences were split by double spaces.
- `recoverage backup --to backups/` writes into that directory, creating it;
  a path that did not exist yet was written as an archive file named
  `backups`.
- Potato Mode's Original Bytes gutter counts in VAs, like its Range row and
  the dashboard's dump; it counted file offsets, so `00001000` sat under a
  range of `0x1001a00`.

## [6.0.0] - 2026-10-07

### Added

- `recoverage open` warns on stderr when nothing accepts a connection at the
  address it opens (a mistyped port, a dashboard that is not running), and
  still opens the tab.

### Breaking

- CLI output a script may parse changed: `stats`, `export` and `check` list
  sections in document order, `stats` and the Markdown export head the `NEAR`
  column `NEAR` (was "Match"), `check --json` reasons use a semicolon where they
  used a dash, and Potato Mode's `NEAR` access key is `N` (was `M`). See
  [UPGRADING.md](docs/UPGRADING.md).

### Changed

- The dashboard headline reads "72.2% of `.text` covered": the figure is
  `.text`'s byte coverage, and "of the target covered" claimed the data
  sections too. On `.text` the section figure follows only when it differs from
  the headline instead of repeating it.
- The legend sets the verdicts (`EXACT`, `RELOC`, `NEAR`, `STUB`, `PROVEN`) in
  the mono the filter pills already used, so the two keys to the map match.
- An empty project is one card, "No coverage documents yet", without the
  search box, the filter pills, the legend, an empty section-tab frame or a
  detail panel around it. The map opens on its own once `rebrew coverage build` or
  Regenerate writes the first document, and a newly built target joins the
  picker without a page reload.
- The detail panel shows its title and copy buttons once a block is selected.
  Copy Symbol appears only for a function that has a symbol, like Copy SHA.
- `recoverage stats` heads its verdict columns `EXACT`, `RELOC`, `NEAR` and
  `STUB` (it called `NEAR` "Match"), groups every count with thousands
  separators, prints `STUB` dim rather than in the red `check` uses for a
  failure, and reads "Functions: 316 of 576 matched". The Markdown export
  takes the same headers and right-aligns its figures.
- `stats`, `export` and `check` list sections in the order the coverage
  document does (rebrew writes load order, `.text` first, as the dashboard's
  tabs do) instead of alphabetically.
- The `serve` banner prints the listener address only when it differs from
  the dashboard URL, and labels the coverage directory "Coverage:" instead of
  "DB:".
- A command run where there is no coverage document names the fix: run
  `rebrew coverage build`, or set `RECOVERAGE_DB`.
- `check` reasons and errors, the regen and backup completion lines, the
  server's 503 and regen 500 details and the log lines use a colon or a
  semicolon where they used a dash, so `check --json` now reports, for
  example, "no tracked cells; coverage is not recorded".
- Potato Mode's legend and filter pills name states the way the dashboard and
  the CLI do: `EXACT`, `RELOC`, `NEAR`, `STUB` and `PROVEN` instead of
  "exact", "near-match" and "Proven (verified equivalent)". The `NEAR` pill
  and its access key are `N` (were `M`), and the map header counts it as `N:`.
- Potato Mode's footer stamps "coverage updated" instead of "DB updated".
- Potato Mode's progress line reads "141,382 B · 316/576 functions matched ·
  72.2% covered" (was "141382b · 316/576 matched · 72.2%"), and its 503 page
  is titled "Coverage unavailable", which also covers an empty coverage
  directory, instead of "Database unavailable".
- `recoverage --help` lists its examples as one aligned block that fits 80
  columns.
- Counts in CLI status lines take their noun ("1 document", "2 origins were")
  instead of "document(s)".
- Help names its placeholders `PATH`, `ARCHIVE` and `PERCENT` instead of
  `<str>` and `MIN_COVERAGE`, `--regen` says it rebuilds the coverage
  documents, and the man page names `rebrew coverage build` instead of the
  retired `rebrew build-db`.

### Fixed

- A target list that failed to load showed the error line, the empty-project
  card telling the reader to build documents, and a picker stuck on "Loading
  targets" together. It now shows the failure once, with its Retry.
- Enter in the search box jumped to the match but left the result list open
  over the head of the detail panel it had just filled.
- The detail panel treated a column rebrew leaves empty (`""`) as a value: it
  drew Ghidra, Function list and Size source labels over nothing, a SHA256 of
  "…" with a Copy SHA that copied nothing, and "Updated by ()". Those rows are
  left out now, and a required column that is empty reads `(n/a)`, which
  replaces the "?" and "—" placeholders some rows used.
- The coverage summary line names why it is unavailable instead of only
  saying that it is.

## [5.0.0] - 2026-10-06

### Added

- The function panel in the dashboard and in Potato Mode shows the note and
  blocker stored on the function's `MODULE.0xVA` row in
  `rebrew-functions.toml` when the C file carries no `// NOTE:` or
  `// BLOCKER:` comment. A comment in the file still wins.

### Breaking

- rebrew 2.23.0 is the minimum version (was 2.16.0). See
  [UPGRADING.md](docs/UPGRADING.md).

### Changed

- Rebuild hints and documentation name `rebrew coverage build` and
  `rebrew coverage catalog`, rebrew's current spelling of `build-db` and
  `catalog`. Regeneration still calls rebrew in process, and the coverage
  document format is unchanged.
- Repeat requests for one function or global detail are served from a bounded
  per-snapshot memo, and the server's caches keep recently read entries
  instead of evicting them in insertion order.
- Typing a search no longer grows the topbar and pushes the map down. The match
  count sits at the end of the field beside Clear, and the guidance line heads
  the match list, which also opens to say when nothing matched. The list is
  wider from `lg`, so names and symbols are no longer cut to a few letters,
  and phones list the name without the repeated symbol.
- Typing in the search box no longer re-folds every cell name, re-highlights
  the open code panes, or resolves a section for every hit beyond the rows the
  list shows; the map reads one precomputed byte per cell for dimming.

### Fixed
- The dashboard's block panel gives a block's size in bytes (`end - start`).
  It printed the cell's width in map units, so a 16-byte block read
  "1 bytes". Sizes also take the singular for one byte.
- The caption under a map dimmed by a status filter counts the undocumented
  blocks the filter never dims apart from the ones that match. A filter that
  matched nothing in the section read "Showing 268 of 821 blocks" beside a
  pill counting 0; it now says no block matches.
- Browser panel-close verification focuses the coverage map by its role,
  avoiding an ambiguous match with the details metadata grid.
- Global detail panels distinguish storage owners, users and declaration sites
  in the SPA and Potato Mode. Library objects, linker imports, backing views,
  compiler literals and layout spans retain their provenance; legacy source
  lists are never assumed to be owners.
- Missing source paths retain their supplied spelling on Windows; invalid binary
  paths cannot crash Potato Mode. Browser SBOM dates support the full documented
  calendar range on Windows. CI probes filesystem capabilities and imports the
  locale test module through a portable file URL.


## [4.3.0] - 2026-10-02

### Added

- A coverage map dimmed by status filters or search now displays an informative
  caption indicating how many blocks remain lit, which rule dimmed the rest, and
  what undoes it.
- Cell names in coverage maps and search jump targets are folded for Unicode
  normalization before matching against search results (`foldCellName`).
- Dynamic cell-state vocabulary resolution across `rebrew.coverage_db` and
  `rebrew.build_db`.
- Strongly-typed `NaiveStamp` regex group matching in date/time formatting.
- `/api/health` answers `degraded` when the newest coverage document is more
  than `config.DEFAULT_MAX_DB_AGE_HOURS` (24) old, and logs the transition the
  way every other health reason does. Stale coverage is the one fault the rest
  of the endpoint stays quiet through: the documents parse, every route
  answers 200, the caches hit, no counter moves and no request is slow, so a
  regen that stopped running days ago read as `healthy` until someone noticed
  the figures were a week out of date. The bound is a constant rather than an
  environment setting, because the build cadence belongs to the rebrew project;
  raise it where it is defined if your coverage is built in batches.
- `recoverage backup` and `recoverage restore`: verified backup and restore of the
  coverage documents, which are this package's only durable state and were not
  covered by anything. rebrew writes each document as a read-modify-write over the
  previous one, so the cumulative status `history` and the `verify_results` are
  carried forward from the file being overwritten rather than from the source tree:
  a regen over a directory whose documents were lost rebuilds the sections, cells
  and functions, and loses both arrays for good. `backup` copies every document into
  one tar carrying a manifest of the members' sha256 digests, reads the archive back
  and recomputes them before reporting success, and publishes it through an fsynced
  atomic rename, so a green exit means a restore could read it rather than that a
  write returned. `restore` verifies every member before the first byte is written
  and then replaces each document atomically, so it completes or leaves the directory
  as it was; it refuses to roll coverage back over a document that has changed since
  (without `--force`), because the transitions it would discard are the ones a regen
  cannot reproduce. The archive defaults to `$RECOVERAGE_BACKUP_DIR`, else a
  `backups/` beside the coverage directory, never inside it. `docs/RECOVERY.md` is
  the runbook: what state exists, which of it a rebuild reproduces, what the RPO and
  RTO depend on, and the restore drill that proves an archive is readable.
- Mounting the dashboard in your own WSGI server is documented: `recoverage.webapp.app`
  is the fully routed application, `recoverage.server.app` on its own registers no
  route and answers 404, and the two things the bundled listener does for you — installing
  the token, CORS and `Host` policy through `server.configure_security(...)`, and the
  admission cap and per-connection deadline — are yours to do, or your host's, when you
  mount the app yourself. The README names `/highlight.js`, the standalone highlighter
  the code panes load on demand, which the packaged-assets route serves and the
  endpoint table did not list.
- Every public function and class in the package now carries a docstring, so
  `help()` and an editor's hover have something to show a consumer: the route handlers
  (`handle_api_asm`, `handle_api_function`, `handle_index`, `serve_repo_file`,
  `serve_static_asset`, `handle_potato`), `cli.main`, `server.clear_target_cache`,
  `server.NameIndex`, `cli.ExportFormat` and the two `stats.start` counters.

### Changed

- `recoverage regen` exits 2 where it exited 1 when `rebrew-project.toml` is
  missing or unreadable as a project file. Nothing was rebuilt in either case
  (rebrew reads the file before any of its own work), so the old 1 reported a
  pipeline failure for what is a misconfiguration, but a script that branched
  on the code — treating non-zero as "the rebuild failed, retry" — now sees 2,
  which this package uses for every other case where the operator has to change
  something first. Retry a 1; do not retry a 2.
- `recoverage open` writes its `Opening <url>` line to stderr instead of stdout.
  The line is status, not data, and `open` is the one command that mixed the
  two: a container entrypoint that captured stdout and treated a non-empty
  result as an opened dashboard was told the tab was open on a headless run
  that exits 1. A caller that reads the URL from `recoverage open`'s stdout gets
  an empty string now. Every other command is unchanged (`export` writes its
  document to stdout, `regen` writes no data at all).

- `docs/RECOVERY.md`'s backup crontab now says which timezone its `03:17` is.
  The five cron fields are a wall-clock time read in whatever zone the host is
  set to, while the archive name `recoverage backup` writes is a UTC instant, so
  on a host that observes DST the name steps an hour against the crontab twice
  a year (`01:17Z` in `Europe/Warsaw` summers, `02:17Z` in winters) and a
  container with no `TZ` of its own lands wherever the daemon's zone puts it. The
  page carries a `CRON_TZ=UTC` crontab, a `systemd` timer with
  `OnCalendar=… UTC` and `Persistent=true`, and what to do on a stock Vixie
  cron, which has no `CRON_TZ`. The archive name itself is unchanged, and is
  pinned by a test against the host's zone.
- The dashboard's first paint got smaller: the syntax highlighter is no longer
  part of the bundle the server inlines into the page, and is fetched the first
  time a code pane opens. Nothing in the first frame reads it, so every visit
  was paying for it. The page itself went from 53,767 to 40,527 bytes
  compressed, and a first visit that never opens a code pane saves those bytes
  outright. A pane opens showing its text immediately and colours it a moment
  later, and if the highlighter cannot be loaded the pane says so instead of
  staying uncoloured with no explanation.
- `GET /api/targets/<target>/data` omits a `search_index` entry's `symbol` when
  it repeats the name the entry is keyed on, which is the case for every
  function rebrew stores one symbol for and for every global (an empty string).
  The dashboard draws a search result's symbol only when it differs from the
  name beside it, and folds both into one haystack, so the copy matched
  nothing the name did not already match. On a 40,000-function target of mangled
  C++ names the response went 180,576 B -> 149,921 B compressed (-17%); on a
  document whose symbols all equal their names, 396,684 B -> 323,866 B (-18%).
  The index is served on the first load whether or not the search box is ever
  opened, so these bytes were on every visit's critical path. A client reading
  `entry.symbol` should treat a missing key as the empty string; the shipped SPA
  already does. An entry whose symbol DIFFERS from its name is unchanged.
  `docs/UPGRADING.md` has the before/after for a client that reads the field.

### Fixed

- A coverage document that declares a NEGATIVE address rendered it as a
  malformed one everywhere the address was shown: the Potato panel, the
  disassembly, the search index, the `/asm` operand column and the hex dump
  each printed `0x-0000001` (or `0x000-1000` in the browser), because
  `f"{value:08x}"` puts the sign inside the field. That is not a hex address
  and resolves to nothing in a debugger. The value is document input, not a
  programming error, and it is now rendered as the unsigned reading of the same
  bits through one helper per language: `server.hex_addr` in the server and
  `format.hex` in the dashboard. A positive address is unchanged, and a 64-bit
  one still prints all sixteen digits beside the padded eight of a 32-bit
  image.
- `recoverage backup`'s verification pass, and therefore `recoverage restore`
  (which verifies before it writes anything), read an archive member to
  whatever length its tar header declares, with no bound of their own, and they
  did it before the manifest was consulted — so an archive recoverage did not
  write (one downloaded, or one from anywhere else) could make the command
  allocate its declared size, and could make it hold every member at once even
  when the manifest named none of them. The sizes are now summed from the
  member HEADERS, which reads fixed 512-byte blocks and no member data, and the
  archive is refused before a single member's bytes are pulled in when one
  member is over `backup._MAX_MEMBER_BYTES` (1 GiB) or the archive is over
  `backup._MAX_ARCHIVE_BYTES` (1 GiB) in total; both refusals name the member.
  A member carrying one name twice is now refused too, rather than the map
  keeping the last one under that name and the digest check passing against it.
- The contributor tools that WRITE a file reported a failure to write it as a
  raw `OSError` traceback instead of a line naming the file and the errno, and
  `tools/normalize_sdist.py` stopped at the first archive it could not read, so a
  corrupt or unwritable `.tar.gz` left the archives after it unreported and
  unnormalized. `tools/bundled_js_inventory.py`, `tools/vendor_manifest.py` and
  `tools/normalize_sdist.py` now name the target they could not write and exit
  non-zero, each in the `print(..., file=sys.stderr); return 1` form the rest of
  the tools already use. The normalizer continues past a bad archive, so one
  unreadable file no longer costs the reproducibility stamp on every other one,
  and its temp-file cleanup can no longer replace the tarfile or gzip error that
  explains the failure with the `OSError` out of the `unlink`.
- A target whose id `rebrew-project.toml` spelled differently from the coverage
  document it was built into served nothing on macOS and Windows. Those filesystems
  resolve `coverage-GAME.toml` and a `[targets.game]` entry to one file, but the
  id in the target list and the key the coverage reader looks its data up by were
  compared with `==`. `/api/targets/game/stats` answered **200 with every figure
  zero** — an empty-looking dashboard for a target whose coverage was on disk, and
  the one answer an operator cannot tell from a fresh checkout — while the spelling
  that did resolve was never listed. `/api/targets` also listed the same target
  twice, `recoverage stats --target game` exited 1, and `/asm` refused the
  original binary. Every join over target identity now folds case, so the same
  project answers the same on every host; each id is still shown and returned in
  its own spelling.
- `serve --regen` rebuilt the whole database and then left no trace of it: it
  ran the same pipeline `POST /api/regen` runs, in the same long-lived
  process, but through the CLI wrapper, which prints and exits. `/api/health`
  then read `runs: 0, in_flight: 0, last_ok: null` for the life of a server
  that had just rebuilt everything, and the outcome reached the log as an
  unfielded `Error:` line a filter on `event=regen` could not match. The
  startup run now opens the same `regen` counters and writes the same
  lifecycle lines, closing the `in_flight` gauge on both the success and the
  failure arm, so one filter finds every rebuild the process made whichever
  entry point started it. The standalone `recoverage regen` command is
  unchanged, for the reason above.
- A dashboard whose `style.css` or `app.js` could not be read logged
  "style.css missing" and "app.js missing", which is equally true of a pruned
  wheel, a `PermissionError` on an install the process cannot read, and a
  half-written asset. Both lines now name the path and the exception class, so
  a broken install is diagnosable without first guessing which of the three it
  was.
- A dashboard already at its concurrent event-stream cap logged its refusal
  while holding the lock that guards the cap, and every other logging path in
  the package takes its own lock on the way to the same module-wide logging
  lock. That inverted the order of the two, so a saturated server could wedge
  every request thread behind a lock the logging path could not release. The
  cap now decides under its lock and writes the warning and builds the 503
  outside it, so the refusal costs nothing but its own log line.
- A regen that completed was recorded under its `Idempotency-Key` only after
  the response was built, so anything in between — the connection dying on the
  way back, a Ctrl+C at the terminal running `serve`, a `SystemExit` from
  somewhere inside rebrew, a logging error — left a finished rebuild with
  nothing in the ledger, and the client's re-send (the retry the key exists to
  absorb) started a second full pipeline over documents the first one had
  already written. The key is now written by the pipeline itself the moment it
  completes, with nothing that can raise between the success log line and the
  write, so a duplicate of a finished run replays whatever the client lost. A
  run that failed or was interrupted is still not recorded, so retrying a
  failure retries for real.
- A regen whose coverage directory could not be resolved (`db_dir` raising
  on a symlink loop, a permission error on a parent, a name the OS refuses)
  skipped the check that a regen writes where the dashboard reads, and said
  nothing. The rebuild ran against an unknown write directory, and the
  cross-process regen lock took its fallback directory instead, so two
  processes stopped seeing each other and could interleave writes to one
  coverage document — the thing the lock exists to prevent. A regen that cannot
  establish where it would write is now refused before rebrew runs, with a
  message naming the project, the `RECOVERAGE_DB` value it disagrees with and
  the underlying OS error; `recoverage regen` exits 2, as it does for the
  directory mismatch, and `POST /api/regen` answers 500 with the same message.
  A regen with no `RECOVERAGE_DB` override is unaffected: there is nothing to
  disagree with, so the run proceeds and the lock's fallback directory is
  named in the log rather than guessed in silence.
- The HTML gate (`make web-lint`) waited on the validator JVM with no bound,
  so a wedged vnu — an exhausted runner, a jar on a mount that never answers —
  held the job until the job timeout with nothing naming the command that
  hung. Each pass is now bounded, and a pass that outlives the bound is
  reported as "the checker could not start" rather than as a finding: nothing
  was validated, which is not the same answer as a document being wrong.
- `recoverage regen` no longer prints rebrew's internal class name on that
  refusal: the missing- or malformed-`rebrew-project.toml` case it reports as
  exit 2 (a `Breaking` change above) now gives the same one-line message
  `stats`, `export` and `check` give, where it used to say
  `Error: rebrew regen failed: ConfigNotFoundError: …`.
- `recoverage --version` could name a different release than the rest of the
  same process. It read the installed distribution's metadata, which is a
  second copy of the version written whenever that install last synced, so an
  editable checkout installed at 4.1.2 and bumped to 4.2.0 since answered
  `recoverage 4.1.2` while `/api/health` and Potato Mode served 4.2.0 — two
  answers to "what version is this" that were about different builds. The flag
  now reads `__version__`, the single source of truth every other surface
  reads, so a checkout, a wheel install and a zipapp all report the code they
  are running. In a tree whose metadata is *absent* (a pruned `.dist-info`, a
  vendored checkout) the flag also died with a `PackageNotFoundError`
  traceback and exit 1; that is fixed by the same change, since nothing reads
  the metadata now.
- The browser SBOM's `created` stamp rendered a year before 1000 without its
  leading zeros (`1-01-01T00:00:00Z`), because `strftime`'s `%Y` is not
  zero-padded below year 1000, so a scanner reading the four-digit year SPDX
  2.3 requires rejected a document the tool had just called reproducible. A
  `SOURCE_DATE_EPOCH` naming an instant the calendar does not have (year
  3170843, say) also escaped as a bare `ValueError` from the conversion
  instead of the one-line refusal every other bad stamp gets. The stamp is now
  rendered through `isoformat` and is range-checked before the conversion.
- The disassembly panel rendered a function whose document spells a negative
  `va`, showing instructions at `0xfffffffffff…` addresses beside the byte
  dump of the very bytes they describe. The decoder's address is unsigned, so
  the slice was already refused for a negative length or file offset but not
  for a negative address; it is refused on the same grounds now, and the pane
  falls back to its bytes alone.
- Potato Mode's function list searched two of the three columns the grid view
  and the API list search, so a row whose address appears only in its
  `vaStart` column (a document whose `va` is 0) matched on neither of those
  two surfaces and on this one. The list now runs the same comparison over the
  same folded columns, through the shared helper.
- `recoverage open` opened `http://127.0.0.1:<port>` whatever the server was bound to, and `serve` opened loopback for every remote bind, so a deployment on a NAMED interface (`--bind 10.0.0.5`, a container publishing one port) got a tab pointed at a socket the bind never reached — a connection refused from the server it was meant to show. Both now open the address the listener actually holds, through one rule: a wildcard bind opens through loopback, a named interface opens on itself, and an IPv6 literal is bracketed. `open` also reads `RECOVERAGE_BIND` (or `--bind`), so the address no longer has to be remembered alongside the port.
- `RECOVERAGE_BIND` accepted an interface spec (`0.0.0.0%eth0`) and a URL pasted into a unit file, and both then failed inside `socket.bind()` with an address lookup error that `serve` reports as "is another instance already running?" — naming neither the variable nor the remedy, after the database watcher, the cache warmup and the browser opener have started. A character no address or hostname can carry is now refused at startup, where the error names the variable. The check is structural rather than a resolver call, because a host whose DNS has not come up is a normal state and refusing it would turn a deployment that works minutes later into a startup error; a `%` stays legal in the one place it belongs, the zone of a link-local IPv6 literal.
- `RECOVERAGE_DEV_API`, the origin the `make web-dev` Vite proxy forwards to, carries the `RECOVERAGE_` prefix and is not a known setting, so a developer who exported it once got "unknown configuration variable" from every command, naming a tool knob this repository owns as a misspelling. It is accepted now, for the same reason the two fuzz knobs are, and it changes nothing `serve` does.
- Warnings about a coverage document (an unreadable one being skipped, a stale
  cached parse being discarded, an unwritable cache directory) reached the log
  with no request id, because their logger was named after the module rather
  than after the package and the id filter only stamps the logger it is
  installed on. They are the lines naming which document is broken, and they
  are read exactly while chasing the 503 they explain; they now carry the same
  id the response header echoed.
- A disconnected event stream wrote nothing. The peer was held beside its queue
  so that a full queue or a refused client could name it, but the disconnect
  itself was silent, so the live-reload client count falling read the same
  whether a tab closed, a laptop slept, or a handler thread died mid-frame.
  The end of a stream is now logged at DEBUG with its peer and its length.
- The disassembly panel decoded every binary as 32-bit x86, so a 64-bit target
  rendered garbage over exactly the bytes a reader selected: a `REX` prefix
  read as the start of the next instruction, and a RIP-relative displacement as
  a ModRM byte. The instruction width is now read from the binary's own
  container header (the PE `Machine` field or the ELF `e_machine`), so a 64-bit
  image decodes at 64 bits. A header that cannot be read keeps the previous
  32-bit behaviour rather than raising, and the width is remembered per
  binary, so a rebuild that changes a target's architecture is decoded at the
  new one's width.
- The browser opener was chosen from the OS name, and its POSIX branch was
  keyed on `system == "Linux"`, so on any other POSIX host a failed or absent
  opener silently fell back to `webbrowser` instead of the detached, bounded,
  reaped launcher the rest of the startup path uses. Every POSIX host now takes
  the POSIX opener; macOS and Windows keep the command each of them owns.
- A block selected on the coverage map could not be closed. Clicking it again
  re-selected it, Escape cleared the search box and nothing else, and clicking
  off the lattice did nothing at all, so the only ways out were switching
  section or target — which is not what a reader who mis-clicked a block, or
  finished reading one, reaches for. The panel stayed open over the map for
  the rest of the session. Clicking the open block now closes it, and so does
  Escape on the map.
- The topbar link to Potato Mode was labelled "Plain HTML", the one place in
  the product that view was not called Potato Mode. It now carries the name
  the README, the no-JavaScript page and the page title all use.
- A coverage directory holding a `coverage-<target>.toml` whose name is not
  valid UTF-8 — legal on ext4, and what a checkout, an archive or a copy off a
  Windows tool produces — took the dashboard down. The target id arrives
  holding the surrogate Python's `os.fsdecode` gives a raw filename byte, and
  every URL built from it raised: `/potato` answered 500 because its links
  percent-encode the id, and the SPA's own requests threw `URIError` because
  `encodeURIComponent` refuses a lone surrogate. Both ends now percent-encode
  the byte the filesystem actually holds, so the target resolves and links to
  it work; Potato Mode's query reader decodes with the matching rule, where it
  previously spelled such an id as `?` and resolved no target at all.
- Potato Mode's failure pages are documents again. The 500 a failed render
  answered with was a bare `<html><body>Internal server error</body></html>`:
  no language, so a screen reader read it in an unknown voice; no title, no
  heading, no landmark, and a document vnu rejects outright. The 503 an
  unreadable coverage directory answers and the "no data for target" page now
  carry the same four things. None of the three is the retro surface a reader
  chooses, so they centre with a stylesheet rather than the served page's
  table layout — which is also what lets them hold a real `main` landmark at
  all, since `main` is not a legal descendant of a table cell.
- `make web-lint` validated the served pages and the 401 page, so a document
  that only ever reached a reader on a 503 or a 500 was never seen by the gate
  at all. The three Potato fallback pages are now written out from their
  module constants and checked strictly, with no obsolete-element filtering:
  they carry no retro markup.
- The SPA's search field named its result list through `aria-controls` even
  while the field was collapsed and the list was not on the page, leaving a
  reference a screen reader could not resolve. It is present while the list
  exists; `aria-expanded` is what says "closed".
- A timestamp in the dashboard that the reader's own timezone cannot place is
  now shown as the document spelled it, instead of as a plausible but different
  date and time. Two shapes reached this: a date that does not exist
  (`2026-02-30`), which used to roll forward and read as the 2nd of March, and
  a time inside the hour a daylight-saving transition skips (`02:30` on a
  spring-forward morning in `Europe/Warsaw`, `America/New_York` and every
  other zone that springs forward), which used to shift past the gap and read as
  `03:30` — a time that did not happen either. The rendering is unchanged for
  every timestamp a reader's clock can actually read, and a timestamp that
  carries a UTC offset keeps naming its exact instant. The repeated hour of a
  fall-back transition is still resolved to the first reading, as before.
- `--cors` now accepts and exposes `X-Request-ID`. The README tells a client
  to send its own so a report can be matched to the server log, and every
  response carries one back; a cross-origin client could do neither, because
  the header was in neither the preflight's allow list (so the request was
  never sent) nor the readable-response set (so the id came back unreadable).
  It is a correlation label and not a credential, so allowing it grants
  nothing, and the SPA's own refusal messages already quote it.
- `make web-lint` runs `lint:html`, a `uv run` reached through a `package.json`
  script, so it resolved `uv.lock` — and the lock's sibling `rebrew` path
  dependency — without the preflight every other `uv`-reaching target carries.
  On a checkout with no sibling rebrew it died inside bun with a bare
  `Distribution not found at file://…/rebrew`. It now depends on
  `ensure-rebrew` and names `make clone-rebrew`, like `make test` and
  `make lint` already did.
- A `rebrew` symlink committed into the tree root is gone. `uv` resolves the
  dependency from `../rebrew`, so an in-tree link never satisfied it: it only
  made a broken bootstrap look finished, and as a tracked symlink it stored one
  machine's absolute path and dangled in CI and in every other clone.
  `.gitignore` now ignores an in-tree `/rebrew`, and CONTRIBUTING says to link
  `../rebrew`.
- Search no longer re-folds every name and address of every function and
  global on every keystroke. The folds are pure functions of a snapshot that
  does not change while the term does, so they are computed once per snapshot
  and each search tests the folded text. On a 20,000-function target, Potato
  Mode's grid search drops from about 520 ms to 300 ms and its function-list
  search from 600 ms to 260 ms; the results are identical, and the differential
  in the suite holds the two paths to the same rows.
- The search box is now an editable combobox: it announces whether its match
  list is open and how a row is reached, and Up/Down walk the list with Enter
  taking the row the reader is on. Before, a screen reader announced a plain
  text field, a keyboard user could reach only the map's own first match, and
  the list was twenty tab stops they had to walk past to leave the search box.
- The search list's active row is marked with the dashboard's own focus ring
  rather than a fill. `surface-2` on `surface` is 1.05:1, so a reader who
  cannot rely on the announcement had no visible indication of which match the
  arrow keys were on. The row also survives forced colors, where the fill would
  not have.
- Every address in the disassembly pane now names what it does. A screen
  reader's list of links was hundreds of rows of `0x00401000` with no way to
  tell them apart.
- The "Skip to main content" link now lands somewhere focusable, so the next
  Tab continues from the start of the content rather than from wherever the
  browser last had focus.
- The repository no longer tracks a `rebrew` symlink pointing at an absolute
  `/tmp` path. It resolved on the machine that committed it and nowhere else,
  so every clone carried a dangling entry, and the build job's copy of the
  tracked tree — the reproducibility rebuild — carried it into that tree beside
  the sibling checkout the same step links in. Linking `../rebrew` in place is
  still the supported way to work in a checkout whose sibling is elsewhere, and
  the path is now ignored so the link is not committed by accident.
- Search in the dashboard missed functions the API listed. The dashboard
  folds a term the way the server does — same composition, same case
  folding — except that JavaScript's `toLowerCase` has no operator for
  full case folding, so a table stood in for the characters it cannot
  rewrite. That table held ten hand-picked ligatures and the other 173
  were simply absent, so a symbol spelled with a micro sign (`µ` rather
  than `μ`), a long `ſ`, or an Armenian or Cherokee ligature was folded
  differently in the dashboard than in the query behind it: the reader
  typed the ordinary spelling, the results panel said no function
  matched, and the same term against the same target returned the row
  over the API. The table now covers every character where the two
  foldings disagree, and it is generated from the same operation the
  server uses rather than typed out, so it cannot fall behind again.

## [4.2.0] - 2026-10-01

### Changed

- A restart no longer re-parses unchanged coverage documents: the parse is kept
  under `$XDG_CACHE_HOME/recoverage/documents/` (`~/.cache/...` when unset),
  keyed by each document's sha256. On a 20 MB, three-target project the first
  load after a restart drops from about 1.9 s to 0.35 s. The first parse of a
  newly written document costs a little more, for the cache write. The cache
  keeps the 64 most recently used documents. An unwritable cache directory
  logs one warning and the dashboard keeps serving.
- A rebuild re-reads only the documents it rewrote. Before, rewriting one
  target re-parsed every target's document.
- A rebuild that rewrites a document with the same bytes no longer
  invalidates anything: rebrew replaces every document on every build, and
  each one used to drop every cached response, change every ETag and send
  every open dashboard a `db-updated` refetch. Now only a change in the
  bytes does.
- `/api/health`'s `caches` block has a `document` row: a hit is a document
  read from that cache, a miss a full TOML parse.

### Fixed

- `/asm`, `/bytes` and the Potato panels follow the original binary: replacing it
  reloads the bytes, revalidates their ETags and refreshes the disassembly. Before,
  they kept serving the previous binary until a document or the project config
  changed.

## [4.1.2] - 2026-09-29

### Fixed

- The dashboard no longer shows "No coverage data for <target>" for a frame
  before the target's data starts loading.
- On a phone, the dashboard no longer jumps down while it loads. The block
  panel and the legend wait for the map instead of sitting under its loading
  line, the loading line waits for the coverage summary above it, and the
  target picker takes a row of its own, so buttons no longer move between
  rows when the target list arrives.

## [4.1.1] - 2026-09-29

### Changed

- The coverage map's verdict fills follow relumea's new token values: the
  light theme's fills are darker and each one now stands out 3:1 from the card
  it is painted on, where they were pale tints under 3:1. In the dark
  theme, and in Potato Mode, `STUB`, thunk and data cells are slightly
  lighter for the same reason.

### Fixed

- On a phone, the dashboard's top bar no longer grows while it loads: the
  section tabs sit on their own row from the first frame, and the target
  picker shows "Loading targets…" until the list arrives, so the page below
  does not jump down when they fill in.
- The dashboard, Potato Mode and the access-token page carry a page
  description.
- The "Access token required" page draws in Archivo and JetBrains Mono like
  the rest of the dashboard. With `--token` set, the two brand font files are
  now served without the token (they are the same public OFL files in every
  install); every other file and endpoint still needs it.
- Potato Mode no longer scrolls sideways on a 1440px or 1280px window. The
  coverage map draws at most 40 blocks per row and wraps the rest onto more
  rows, where a 64-column section used to draw a 1728px map.
- On Windows, `recoverage export --format csv` keeps a line break inside a
  section or target name as written, where it came out as `\r\n`. Rows end
  in the platform's line ending, including when stdout is not UTF-8.
- On Windows, a coverage document stamped after the year 3000 no longer turns
  `/api/health` and Potato Mode into a 500. The date renders as it does on
  Linux and macOS, clamped to 9999-12-31 past the last one it can print.

## [4.1.0] - 2026-09-29

### Changed

- The dashboard, Potato Mode and the token page wear the relumea brand: the
  shared light and dark tokens, Archivo and JetBrains Mono served from the
  wheel, the shared 24-unit icon set, and verdict colours that match every
  other relumea surface (`STUB` is grey, red is kept for failure). The theme
  follows the OS until the header toggle picks one.
- The search status line reads `33 matches for "Init". Press Enter for the
  first, or pick one below.` in the dashboard and in Potato Mode.
- On the coverage map, `RELOC` blocks are dotted, `PROVEN` blocks hatched and
  padding ruled, and the legend and filter swatches carry the same marks. The
  relumea fills put `EXACT`, `RELOC` and `PROVEN` in one green and `STUB` and
  padding in one grey, so the fill alone did not tell them apart.
- The token page is plain HTML5 that follows the OS light or dark theme, and
  it is now checked by the HTML validator with the other served pages.
- Potato Mode's search box asks for a "Function name or address", like the
  dashboard's.

### Fixed

- A verify record's unmeasured figures (`diff_lines`, `reg_delta`,
  `similarity`) are served as `null` instead of `""`, so the detail panel no
  longer draws labelled rows with no value. An empty compiler reads `(n/a)`
  and an empty blocker row is left out.
- On a phone, the detail panel's copy buttons wrap under the function name
  instead of squeezing it to one letter per line.
- The detail panel prints `9/28/2026, 8:34:34 PM (Δ0 B)` and
  `verify (9/22/2026, ...)` with their space again. The served page ran the
  already-minified bundle through a second minifier that does not understand
  template strings; the bundle is now inlined as built.
- The section tabs draw at the chip radius they ask for, not the button's.
- The `/api/targets` preload is used instead of discarded, so a page load asks
  for the target list once and logs no preload warnings.

### Removed

- The three unused asset constants in `recoverage.potato`: `PANEL_HDR_PNG`,
  `SCANLINE_PNG` and `TOPBAR_SVG`. The brand move replaced the base64 assets
  they held with the relumea mark, and no template reached for them, so
  `from recoverage.potato import TOPBAR_SVG` is an `ImportError` where it
  imported. (Recorded here after 4.1.0 shipped: the removals were real and
  user-visible, and the release notes are the only record a consumer of that
  version reads.)

## [4.0.0] - 2026-09-29

### Added

- The dashboard's detail panel carries a `Copy SHA` control for the SHA256 the
  panel abbreviates to 16 characters. The abbreviated row is enough to
  recognise a digest beside another report, and there was no way to read or
  take the rest of it; the full digest is now also on the row's tooltip.
- The Data Inspector pane in the detail panel carries the same `Copy` and
  `Open` controls the three text panes carry. A data block's readings (the
  int/uint columns, the string prefix) were the one pane a reader could only
  read off the screen, and a copy now hands over one `label: value` per line.
- Every row of the search result list names the section its match is in, not
  only the rows already in the section on screen. A target-wide term matches
  `.text` and `.rdata` alike, and two rows in different sections read
  identically, with the pick switching tabs as a surprise. The section on
  screen is still the one marked in the accent, as "in <section>".
- The `sbom` job publishes the browser half of the dependency tree as an SPDX
  2.3 document (`recoverage-browser-spdx`) beside the text inventory. The
  Python half was already a hashed export a vulnerability scanner reads, and
  the browser half was a line per package, so the Preact and highlight.js that
  run compiled inside the wheel were described in a shape no tool ingests. The
  document names each shipped package's resolved version, its `bun.lock`
  tarball digest, and the license `NOTICE` credits. `make browser-sbom-spdx`
  prints it without CI.
- `GET /api/health` reports an `auth` block (`failures`, `throttled`,
  `locked_peers`) and a `requests.transport_rejected` counter. A peer working
  through the `--token` gate is answered 401 and then 429, neither of which is
  a 5xx, and a request the HTTP transport refused (an over-long request line, a
  malformed one, a client that stalled) never reaches a route at all: both were
  visible only as log lines, so nothing an operator polls said a
  network-reachable server was being scanned. `locked_peers` is a gauge that
  drops with the throttle window, so an active lockout reads `degraded` and
  recovers on its own rather than degrading every probe until a restart.
- The dashboard lists what a search matched, under the search box in address
  order, and a row jumps to that block. The count and Enter-to-the-first were
  the only answers, so a term matching hundreds of functions could be reached
  no other way than narrowing the spelling until one match survived. The list
  is capped at 20 and says how many it left out.
- `Escape` in the dashboard's search box clears the query, the list and the
  map's dimming, the way it does in a search box everywhere else.
- A failed read in the dashboard carries a Retry, and the map area shows the
  failure in place of the grid instead of a "Loading coverage data..." line
  that never resolved. The retry re-runs the read that failed; the only way
  back before was reloading the page, which threw away the target, the section
  and the search with it.
- The wheel and the sdist ship `recoverage/py.typed`, so a project that imports
  `recoverage.server`, `recoverage.config` or `recoverage.metrics` gets the
  annotations this package ships instead of having them dropped at the package
  boundary. Importing recoverage from a typed codebase previously checked
  nothing, because the installed package was unannotated as far as any type
  checker could tell.
- `recoverage export --json` is the shorthand for `--format json`, the
  spelling `stats`, `check` and `config` already take. Naming both, with a
  `--format` that is not `json`, is a usage error (exit 2) rather than a flag
  silently winning.
- `SIGTERM` stops the dashboard the way Ctrl+C does. `systemctl stop`,
  `docker stop` and a pod eviction all send it, and its default disposition
  killed the process where it stood: the accept loop never unwound, the
  deferred browser opener was not cancelled, and every request in flight was
  cut mid-body. A stop signal now takes the same path the keystroke takes and
  exits 0.
- `GET /api/health` reports `p50_ms` and `p95_ms` beside the existing
  `mean_ms` and `max_ms`, taken over the most recent 512 timed requests
  (`latency_window` says how many). A mean over a mostly-fast window and a
  worst-since-start maximum cannot tell one slow request from every request
  getting slower, which is the question an operator has while the dashboard
  is slow.
- `GET /api/health` carries a `caches` block: hits and misses for the `/data`
  payload memo, the `/stats` memo and the `If-None-Match` revalidation every
  cacheable endpoint answers. A dashboard whose response time grew used to
  look identical whether the coverage build got bigger or the cache stopped
  being consulted; the counters say which.
- A `/data` payload build whose leader thread is killed leaves a claim no
  waiter can wake on. The follower that times out on it already reclaimed the
  key and rebuilt; it now also logs one line naming the target and section
  whose build it took over, and `requests.stale_claims` in `/api/health`
  counts them, so a killed builder is not just a slow dashboard.
- Each release now ships a browser-bundle inventory alongside the Python one.
  The `sbom` job uploads `recoverage-browser-sbom`: the npm packages
  `make web-build` compiles into `src/recoverage/assets/` (preact, highlight.js,
  tailwindcss, clsx, tailwind-merge, class-variance-authority), each with the
  version and tarball digest `bun.lock` pinned. The wheel ships that directory,
  so the browser half of the dependency tree runs in a reader's browser with
  nothing on disk to identify it by, and the existing `recoverage-python-sbom`
  export reads `uv.lock`, which cannot see it. `make browser-sbom` prints the
  same inventory, and `NOTICE` names both artifacts.
- The wheel installs a man page (`<prefix>/share/man/man1/recoverage.1`) for
  the `recoverage` entry point, covering every subcommand, flag and
  `RECOVERAGE_*` setting `recoverage --help` lists, with the exit codes and the
  environment each flag defaults from. A system or user prefix puts that
  directory on the man path, so `man recoverage` works on such an installed
  copy; a virtualenv prefix does not, and a reader who installs into one finds
  the page at `$VIRTUAL_ENV/share/man/man1/recoverage.1` and can add that
  directory to `MANPATH`. An installed copy previously shipped the entry point
  and no documentation for it at all.
- The dashboard prints the target's coverage and the section on screen above
  the map: `82.4% covered, 1,234/1,500 functions matched` and the active
  section's per-state block counts with its own covered percentage. Potato Mode
  already showed both from the same numbers, so the two views of one target
  could not disagree about the map below them. Each state count is also the
  filter pill for that state, so "where are the stubs" is one click on the
  number that answers it.
- The server log's request and regen lines now carry their counters as named
  fields (`method`, `path`, `status`, `duration_ms`, `route` on a request;
  `event=regen`, `outcome`, `duration_s` on a rebuild), rendered as
  `key=JSON` pairs after the message. The prose is unchanged, so reading the
  terminal is unaffected, but a log aggregator can now filter on a status or
  an outcome and pivot from a `/api/health` anomaly to the requests behind it
  without a regular expression. Lines that carry no fields, including every
  record from bottle and rebrew, render exactly as before.
- `GET /api/health` carries a `connections` block (open, max, refused) for the
  connection cap, the same saturation reading `streams` already gave for the
  event-stream cap. A server at that cap answers 503 to every new request
  while the connections it already holds keep rendering, so health read
  `healthy` while refusing every new tab. A refused connection now also
  answers `degraded`, naming the count and the cap.
- `GET /api/health` carries a `config` block with the settings the running
  process resolved at startup, so a deployment can ask the server itself what it
  is running with. `recoverage config` re-resolves the environment of the shell
  that runs it, which is not the server's environment under a unit file or a
  container spec. The token is reported as `set`/`unset` as everywhere else,
  the coverage directory stays in the endpoint's own basename-only `db` block,
  and the block is `null` in a process that never ran `serve`.
- The dashboard toolbar carries an **HTML** link to Potato Mode carrying the
  current target, section, search and filters. Potato already linked back to the
  SPA; the SPA had no way out to it.

### Breaking

- **The dashboard frontend is a Preact + Tailwind bundle.** The VanJS SPA is
  gone: `app.js` and `detail.js` are replaced by one built bundle, `style.css`
  is compiled by Tailwind, and the vendored `van.min.js`, `hljs*.js` and
  `hljs.css` assets are no longer shipped. Anyone serving or caching those URLs
  by name has to update: only `/app.js`, `/style.css`, `/print.css` and
  `/favicon.svg` are still answered from the assets directory.
- **The inlined shell is ~50 KB brotli, not ~14 KB.** It cannot fit RFC 6928's
  initial congestion window, so `ui._TCP_CWND_BUDGET` is now a 90 KB ceiling
  with headroom over the measurement rather than the protocol constant. The
  shell still paints without a render-blocking subresource request, and
  highlight.js is inside the bundle instead of being fetched on first use.
- **`/` carries `<div id="root">` and no static markup.** The shell markup a
  scraper or a stylesheet hook matched before is gone with the script that built
  it.
- **`?index=` on `GET /api/targets/<target>/data` is `0`, `1` or absent, and
  anything else is a 400.** `?index=false` and `?index=no` used to read as
  "on", so a caller asking for the omitted payload got the whole `search_index`
  back with nothing in the answer saying so. They now get the same 400
  `?format=` and `?status=` already answer. Send `?index=1` for the old
  behavior, or drop the parameter.
- **`?sort=` on `GET /api/targets/<target>/functions` is checked.** A column
  the list does not carry, or a direction other than `:asc`/`:desc`, answered
  `200` with a full page in the default `va` order and nothing in the answer
  to say so, so a client that had its own column list, or spelled the direction
  its own UI label showed, silently got data in an order it never asked for. It
  is now a 400 with `{"code": "bad_request", "error": "invalid sort"}` and a
  `detail` naming every accepted spelling, the contract `?status=`, `?format=`
  and `?index=` already had. A bare column, an empty `?sort=` and an absent
  parameter are still the default.
- **The 503 an unreadable `rebrew-project.toml` answers now reads
  `error: "Database unavailable"`, the string every other coverage-read 503
  already carried.** Its `code` was `db_unavailable` and is unchanged, so a
  client matching on `code` is unaffected; one matching the human-readable
  `error` text has to compare the new string.
- **A server refuses connections past 128 concurrent ones with a 503 and a log
  line.** Every accepted connection already had a socket deadline, which bounds
  how long a handler thread lives but not how many exist. A deployment that
  held more than 128 (SSE clients, browser connections, a crawler) is now
  refused past the cap; `RECOVERAGE_MAX_CONNECTIONS` raises it, and
  `/api/health`'s `connections` block reports the reading.

### Changed

- `recoverage config`'s help, `recoverage serve --help` and the man page now
  say what the preflight can and cannot check: `config` reads the environment
  and declares no setting flags, so it resolves the same values and runs the
  same validation `serve` does for a deployment configured through
  `RECOVERAGE_*`, and a flag passed to `serve` in argv is neither visible to
  it nor checked by it. Both texts claimed "the same merge and validation
  `serve` runs" without the limit, so a deployment gating on `config` exiting 0
  had checked nothing about the flags it was about to pass.
- `RECOVERAGE_CORS_ORIGIN` set to a value that names no origin, where before
  only an empty one was refused (`,` and `" , "` parsed to an empty list, since
  the empty items between separators are dropped), is a startup error like the
  empty value already was. A unit file, a container env or a CI job that spells
  "not configured" as an empty value started a server with CORS on and an
  allowlist of nothing, which refused every cross-origin read it was configured
  for. The two CORS startup warnings and the loopback-bind acknowledgment now
  name the `RECOVERAGE_*` spelling beside the flag, so an operator who
  configured through the environment is not sent to argv.
- `recoverage regen` writes nothing to stdout. Its progress line and its
  "Done — N coverage document(s) written to ..." completion line are status,
  and they now go to stderr with the errors that were already there, so a
  script reads the outcome from the exit code and `serve --regen` keeps the
  startup banner alone on stdout.
- The dashboard's rebuild button reads "Regenerate" rather than "Reload". It
  runs rebrew's catalog analysis for minutes, which is not what "Reload", the
  browser's own word for a page refresh, told a reader to expect. The empty
  states name the same button instead of telling the reader to reload the page
  by hand.
- Tapping a block in the dashboard on a narrow viewport brings the detail
  panel into view. The panel sits below the map there, and the map is as tall
  as the page, so the tap appeared to do nothing.
- The dashboard's detail panel names how to open a block (click one, or press
  Enter in the search box) instead of showing "(select a function)".
- The strict mypy gate now covers `tests/conftest.py` and
  `tests/coverage_fixture.py` beside `src/` and `tools/`. Those two are the
  slice every other test file is built on, and a checker that skipped them
  checked the tests against no contract at all.
- `GET /api/targets/<target>/functions/<va>` revalidates. It was the one
  DB-derived read served `no-store` with no validator, so a client watching a
  cell re-downloaded the whole row on every poll while `/stats`, `/data`, the
  function list, `/asm` and `/bytes` all answered 304. The tag covers the
  coverage snapshot, the target and the requested spelling, and the response
  body is unchanged.
- `serve` and `recoverage config` now warn when the coverage directory holds
  no `coverage-*.toml`, or does not exist. Both serve an empty target list,
  which reads as a healthy zero on every figure the dashboard shows; the
  likeliest cause is a service started from a directory that is not the project
  root, and the only clue used to be a map with nothing on it.
- A `RECOVERAGE_TOKEN` (or `--token`) carrying surrounding whitespace, an
  interior space or a control character is now a startup error, where it
  started a server that answered 401 to every reader. Request headers arrive
  trimmed and the gate compares the extracted credential byte for byte, so such
  a value is one no client can present, and the banner still read `token=set`.
  The message names the problem, never the value. An empty token is unchanged:
  it is the documented way to run unauthenticated.
- `RECOVERAGE_DB` naming something that exists and is not a directory is now a
  startup error, where it resolved to a path no `coverage-*.toml` glob can
  match and the dashboard served an empty target list, which reads as a healthy
  zero rather than as a wrong path. A path that does not exist is still
  allowed: a service may start before its first `rebrew build-db`.
- A request id the server mints for itself is now a per-process counter
  (`000000000001`, `000000000002`, ...) rather than 12 hex digits of OS
  entropy. The value is a correlation label on the log line, the
  `X-Request-ID` header and the RED counters, and nothing is authorized by it;
  the same sequence of requests now produces the same ids, so two runs of it
  can be compared field for field. An `X-Request-ID` the caller sends is
  still used, capped and escaped as before.
- `RECOVERAGE_CLIENT_TIMEOUT` now accepts `16` seconds and above, where it
  accepted `5`. A deadline at or under the 15 s SSE heartbeat closes healthy
  `/api/events` streams on the clock instead of on the peer going away, so the
  values in between were accepted configurations that cut live reload short.
  The default (120) is unchanged.
- `POST /api/regen` with an `Idempotency-Key` whose run is still going now
  answers `202` with `{"ok": true, "in_progress": true}` and
  `Idempotent-Replay: in-progress`, where it answered `429` before. A regen
  runs for minutes and a proxy gives up long before that, so the client's
  retry reaches the server while the first run still holds it: the 429 read as
  a failed regenerate, the Reload button said regeneration was unavailable,
  and the next click started a second full pipeline. The 202 says the work is
  under way, and the dashboard holds its in-progress line. A key that has
  completed still replays its recorded result, a run that failed is still
  retried for real, and a request carrying no key still re-runs.
- `GET /api/targets` revalidates instead of being re-downloaded. It is the one
  request the dashboard cannot avoid (the shell preloads it and the app fetches
  it with `cache: "no-cache"`), and it was served `Cache-Control: no-store`
  with no `ETag`, so a reloading browser had nothing to revalidate against and
  fetched the whole list again every load. It now carries a strong `ETag` over
  both inputs the list is built from (the coverage documents and the stat of
  `rebrew-project.toml`, so a target added to the config is visible before any
  build writes a document for it) and answers `304 Not Modified` when neither
  has moved. `max-age` stays at zero: the list changes under a running server.
- The dashboard shows a first frame before its bundle runs. The page was blank
  from the first byte until the inlined script had been parsed and run and the
  data behind `/api/targets` and `/data` had arrived, because `#root` was
  empty. The shell now ships a `Loading coverage…` status line inside it, which
  the app clears as it mounts.
- `GET /api/targets/<target>/functions` revalidates instead of answering
  `no-store`: the page is a pure function of the coverage snapshot and its
  query string, so it carries a hashed `ETag` and answers `304` on
  `If-None-Match`, the same contract `/stats`, `/data`, `/asm` and `/bytes`
  already had. Every parameter that shapes the page is in the validator, so a
  page the client does not hold can never be answered as the one it does.
- The `304` a revalidating API read answers now carries `Vary:
  Accept-Encoding`, the header its `200` already sent. Every one of those
  bodies is content-negotiated, and a shared cache keyed without it could hand
  a compressed body to a client that accepted none.
- Every command's `--help` names the value a flag takes (`--port PORT`,
  `--target TARGET`, `--min-coverage MIN_COVERAGE`, `--log-level LEVEL`,
  `--bind ADDRESS`, `--cors-origin ORIGIN`, `--token TOKEN`, `--section
  SECTION`) instead of the `<str>` a text option defaults to, and every
  command now states the exit codes it can end on. `check`, `open` and
  `config` documented theirs; `serve`, `stats`, `export` and `regen` did not,
  so the contract a script depends on was readable from three of seven
  commands.
- `lucide-react` is no longer a devDependency. Nothing imported it: the
  dashboard runs on preact/compat and draws no icon from the package, so the
  only thing it did was pull `react` into `bun.lock` for every contributor and
  CI runner. NOTICE and the README's bundled-library table drop it for the same
  reason, and `tests/test_supply_chain.py` now holds the npm half of the
  reachability rule the Python side already had: a devDependency that no source
  imports and no gate runs has to name the mechanism that still needs it.
- Batch VA lookups (`POST /api/targets/<target>/functions`) and the
  cell-detail panel's verify rows resolve through a per-snapshot index instead
  of scanning the globals and `verify_results` arrays per requested VA, and a
  search term is folded once per query rather than once per row and column.
  Answers are unchanged, including which global wins a repeated VA.
- The README no longer opens its install section with `pip install recoverage`.
  The wheel declares `rebrew>=2.16.0` as a runtime dependency and rebrew is
  resolved from a sibling checkout, so that command stops at resolution with an
  error naming a distribution rather than the checkout that fixes it. The
  section now leads with the bootstrap that works and says what the one-line
  install becomes.
- `make all` now also builds the distribution and checks the committed
  dashboard bundle against `web/`, so the two CI jobs it did not mirror
  (`build`) fail on a workstation instead of after a push. The new
  `make check-bundle-clean` is the check on its own: `make build` regenerates
  `src/recoverage/assets/app.js` and `style.css` before packaging, so a commit
  carrying a stale bundle still produced a good artifact and passed every other
  gate. The CI `build` job runs it too, because the two-build reproducibility
  comparison cannot tell a stale commit from a fresh one.
- `GET /api/targets/<target>/data` takes `?index=0`, which omits the
  target-wide `search_index` from the payload. The dashboard passes it on the
  section-switch request, which already holds the index, so a tab click stops
  re-sending a payload that grows with the target's function count. The key is
  part of the ETag inputs and the memo key, so the two shapes stay separate
  representations. A request without the parameter is unchanged.
- The dashboard starts `/api/targets/<target>/data` as soon as the page names a
  target in its URL, in parallel with `/api/targets` instead of behind it, so a
  reload or a shared link spends one round trip less before the map appears. A
  target the server no longer serves falls back the way it always did.
- An empty `vas` array on `POST /api/targets/<target>/functions` now carries
  the `detail` field every other API error does.
- The README documents every `/api/` query parameter (default, accepted range,
  what is rejected) and a real `/functions` response, and names the SSE
  connection-cap 503 as one of the errors carrying `retry_after`.
- The detail panel stacks under the map below 1024px instead of taking a fixed
  460px beside it, which squeezed the map to an unusable column on a phone.
- The Reload button reads "Regenerating..." while a regen is in flight, and the
  code viewer's Copy button reports "Copied!" or "Failed" like every other Copy
  button. It was the one copy control that gave no sign of having run.
- The Potato Mode function list says "first N of M results" and names the cap
  when the list is truncated. It read the capped row count as the total, so a
  truncated page looked complete.
- The "database unavailable" page and the 503 `detail` string tell the reader to
  run `rebrew build-db`, which runs the catalog itself, rather than a
  two-command sequence with no first step to run.
- The dashboard is built from `web/` with Vite, Preact (through
  `preact/compat`), TypeScript, Tailwind CSS 4 and shadcn/ui primitives, all
  themed from the same token layer the VanJS stylesheet carried. `make web-build` produces
  `src/recoverage/assets/app.js` and `style.css`; `make build` runs it first,
  and the CI build job rebuilds in both trees to prove the committed bundle
  matches its sources.
- Syntax highlighting is compiled in from the `highlight.js` npm package (core
  plus the `c` and `x86asm` grammars and the dashboard's own `hex` language)
  instead of being fetched as three separate scripts, so the pane no longer
  has a state where it renders unhighlighted.
- `NOTICE` credits the libraries compiled into the bundle.
- `RECOVERAGE_MAX_CONNECTIONS` and `RECOVERAGE_CLIENT_TIMEOUT` make the two
  serving limits a deployment chooses instead of a constant in the source. The
  cap is an integer `1`-`65536` defaulting to `128`, the cap this release
  introduces; the deadline is an integer `16`-`86400` seconds defaulting to
  `120`, a per-socket-operation bound rather than a lifetime any live stream
  has to clear. Both resolve at startup like every other `RECOVERAGE_*`
  setting, so a value outside the range is the exit 2 a deployment finds at
  boot rather than a refused connection later. `recoverage config` prints the
  resolved pair.
- `/src/<file>` and `/original/<file>` negotiate their encoding like every other
  body in the package. A text file over 1 KB answers brotli, zstd or gzip
  according to the request's `Accept-Encoding`, carries a strong `ETag` hashed
  from the file's bytes and its accepted-encoding key, and
  `Cache-Control: no-cache, must-revalidate`, so a conditional request answers
  304. The code panes download a whole `src/<target>` file on a selection and
  the tree is text, so the transfer is where the time was. A `Range` request, a
  file under the floor, a suffix that is not text, and a client that cannot
  decode any of the three are still bottle's `static_file` answer, headers and
  404 included. The dashboard also stops fetching `/original/<target>.dll`
  with the page and defers it to the first selection that needs it.

### Fixed

- **The dashboard's first frame could render a light header over a dark page,
  with the wordmark and the legend unreadable.** The shell painted the dark
  default and the bundle applied the stored or preferred theme a frame later;
  the topbar and every panel take a new theme instantly, because nothing
  transitions them, while the ground, the wordmark and the legend's colour
  cross-fade over 300ms. The frame in between was a light header on a dark
  ground, with the wordmark and the legend mid-swap on both. The theme class is
  now set by the shell before the first paint, from the same stored setting and
  media query, so the first frame is the theme the app settles into.
- The legend under the map and the per-state chips in the stats strip drew
  their colour from a fill token on a `<span>` that no rule sized, so every
  swatch was 0x0: the key to the map printed the state names without the
  colours they stand for. `web/app/index.css` carries the `.swatch` rule again
  (12px, the theme's hairline border), so the legend and the strip show the
  same squares the map paints.
- Every control in the dashboard rendered its label at the browser's default
  16px instead of the 12px the type scale gives `text-label`. `tailwind-merge`
  reads a `text-*` class it does not know as a text COLOUR, so a control
  carrying both a size and a colour lost the size to a conflict that never
  existed. `web/app/lib/cn.ts` declares the app's five scale names as font
  sizes, which keeps a size and a colour apart while the stock sizes merge as
  before.
- The coverage map's frame wore the chip tier's 2px corner while the detail
  panel beside it wore the frame tier's 4px; two boxes in one row with
  different corners read as two layouts. Both are `rounded-control`.
- The stats strip printed a section's coverage unlabelled beside the target's,
  so on a complete project the same figure read twice in one line. The
  section's figure now names its section (`.text 27.2% covered`). Both served
  values are still shown; neither is re-derived in the browser.
- Potato Mode's skip link sat above the page frame, half outside the viewport's
  top edge. It is now the header's first row, inside `#topbar` and in flow:
  Potato Mode ships no stylesheet, so it cannot be hidden until focused the way
  the SPA hides its own, and a link inside the frame is the one place it can be
  neither clipped nor painted over the header.
- The toolbar's filter pills are single letters. A key under them now names
  every letter in the words the map's legend already uses (`E Exact match
  R Reloc match M Near-match S Stub P Padding V Proven X Problem`), drawn from
  each pill's own tooltip so there is one vocabulary rather than two. The pill
  labels themselves are unchanged.
- A regeneration the server answers 202 for (a re-send that reached the run its
  own first request started) left the dashboard's notice line reading
  "Regenerating..." with nothing running behind it and the button already back
  to "Regenerate", so the only move left was to ask for a second pipeline. The
  line now says the regeneration is already under way and that the map
  refreshes by itself when it finishes, which is what the `db-updated` event
  then does.
- **A refused `POST /api/regen` raised `NameError` and answered 500.** Every
  arm of the endpoint's security gate (a peer that is not loopback, an `Origin`
  that is not this dashboard, a failed token) routes through the one helper
  that logs the refusal, counts it and answers the 403, and that helper named
  a peer accessor that does not exist. The refusal therefore logged nothing,
  counted nothing and escaped the handler as an unhandled error, which is the
  opposite of what it was written to do.
- `src/recoverage/assets/.scratch_head.js`, a minified scratch copy of the
  bundle, was committed into the directory `make web-build` writes and
  `pyproject.toml` packages. It was not in `BUNDLE_ASSETS`, so `make build` and
  `make web-lint` both failed on it.
- **The deferred browser opener slept on the wall clock, not on `clock`.**
  `serve --open` probes the listener before it opens a tab, and the loop read
  its deadline through `recoverage.clock` but parked between attempts on
  `time.sleep`, so a start whose listener never came up took real seconds the
  test that drives the probe has to wait out, and two runs of the same request
  sequence differed by however long the wall clock decided. `clock` carries
  `sleep` beside its two reads and the loop uses it, so the whole poll is
  driven from one place. Production behaviour is unchanged: the function is
  `time.sleep` under another name.
- **A `[targets.X].binary` outside the project tree was read and served.**
  The disassembly and raw-byte endpoints load the binary a project's
  `rebrew-project.toml` names, and the value was joined onto the project root
  without a containment check: a parent hop or an absolute path in the file
  made `/asm` and `/bytes` answer with the bytes of any file the process can
  open. A configured binary now has to resolve inside the project tree (a
  symlink out of it is refused too), and the refusal is logged, so a target
  with no binary configured and one whose binary is out of bounds are
  distinguishable in the log.
- **A percentage kept its sign only for a reader whose digits are Latin.** The
  dashboard spells every figure in the reader's own locale, so an Arabic or
  Hindi reader got Arabic-Indic digits beside a `%` that carries no script of
  its own. Interpolated into a sentence, the sign moved to the other end of its
  own number. Every percentage printed with a sign is now one isolated run, the
  same mechanism the dashboard already uses for a name out of a coverage
  document, and a block index is spelled like the counts beside it.
- **A Potato Mode coverage failure could split the log line that records it.**
  The "coverage unavailable" warning names the coverage directory and the
  parse error that made it unavailable, and it claims to mirror the API's
  `db_unavailable` line, which escapes both: the directory comes from
  `RECOVERAGE_DB` or a project's `db_dir`, and the cause quotes a document the
  reader rejected, so either can carry a line break. A target id or a directory
  name holding one turned the single record of a 503 into two entries, the
  second of which reads as an unrelated message. The same escaping now covers
  the "source file unreadable" line in a code panel, whose path and cause come
  out of the document too.

- **An install missing the SPA shell answered `/` as a bare 500.** The shell's
  two siblings degrade to an empty string, because a missing stylesheet or
  bundle still leaves a page that renders, so each is read under a guard that
  logs what is absent. `index.html` has no degraded form and was read bare: a
  package installed without it logged a `FileNotFoundError` naming no file,
  which is the whole of what an operator has when a wheel arrives with an asset
  pruned. It now raises a `MissingAssetError` naming the path, the cause and
  the remedy, while the warm-up keeps deferring the build to the first request
  exactly as it did for any other read failure.

- **A failure to release the cross-process regen lock replaced the regen
  failure.** The advisory lock is dropped by the descriptor close whether or not
  the explicit unlock succeeds, so an `OSError` out of the unlock reported a
  release the kernel was about to perform anyway, and it escaped in place of
  what the run had said: rebrew's exit status, or its traceback. The unlock
  error is now dropped only on the way out of a body that raised, where there
  is a better answer to give, and still surfaces after a run that succeeded,
  since a silent failure there would leave the next regen refusing against a
  lock no process holds.

- **A section name holding a non-breaking space made `/api/.../data` answer
  404.** `?section=` was trimmed with `str.strip()`, which removes every
  character Unicode calls whitespace, so a name ending in U+00A0, a thin space
  or U+FEFF was compared as a name the document does not hold. The filter is
  trimmed of ASCII whitespace only now, like every other term in the package.

- **`recoverage config` died on a coverage directory whose name is not
  UTF-8.** The path is read with `os.fsdecode`'s `surrogateescape`, and stdout
  was pinned to UTF-8 with `strict` encoding, so one undecodable byte in a
  mounted or extracted directory name raised `UnicodeEncodeError` before the
  command printed anything. stdout now uses the same replacing handler the log
  and the warnings already use.

- **The cell detail panel coloured a state the function list did not.** The
  list folded the cell's `state` before looking up its colour and the panel did
  not, so a document spelling a state `Exact` rather than `exact` was drawn in
  the exact-match colour in one place and the default text colour in the other.

- **A refused regenerate was invisible, or filed as a broken pipeline.** The
  four security arms of `POST /api/regen` (a remote peer, a present-but-empty
  `Origin`, a foreign origin, `Sec-Fetch-Site: cross-site`) answered 403 and
  wrote nothing: the request never entered the pipeline, so no regen line was
  produced, and the per-request line is only logged above the slow-request
  threshold. A cross-origin attempt against the one privileged operation
  reached neither the log nor `/api/health`. Each now logs a warning naming
  the reason and the peer, and counts under `regen.rejected`.
- A second `rebrew build-db` over the same tree (`RegenBusyError`) was logged
  as `Regen failed after 0.0s` and counted as a regen failure, so a cron job
  overlapping the dashboard's own regenerate reported a broken pipeline and
  put a red line where there was none. It is now a refusal, logged at info and
  counted under `regen.rejected`; `regen.failures` is the count of runs that
  ran and failed.
- The dashboard's error notices and its regenerate notices no longer throw the
  server's reason away. Every error message a failed request produces carries
  the server's `X-Request-ID`, and a refused regenerate carries its status,
  detail and id, so what a reader reports can be found in the server log
  instead of arriving as one generic "unavailable" line.
- An unreadable coverage directory wrote one warning per page load for as long
  as it stayed unreadable: `/api/targets` is the request the dashboard cannot
  avoid, and the fallback to the config-only list fired the line every time.
  It now logs the outage once, the recovery once, and stays quiet in between.
- The log lines that report an unreadable coverage document (`/api/targets`,
  `/potato`), a source file that cannot be read and a DLL that fails to load
  interpolated the document's or the project's own text unescaped, so a value
  carrying a line break split the entry. They are escaped like every other
  request log argument, and the two that had no fields to pivot from now carry
  the request's status and route.
- A connection that ends on the socket deadline or because the peer vanished
  left no trace at all. Each now writes one debug line naming the peer, so a
  client holding an admission slot without ever sending a request can be told
  apart from an idle browser tab.
- A failed rebuild logged the exception's class and message with no traceback,
  so a pipeline that died inside rebrew after two minutes left nothing to
  locate the cause with. The failure line now carries the frames.

- **`RECOVERAGE_LOG_LEVEL` accepted a number no record clears.** The name arm
  already refused an unknown level, because it reaches `basicConfig` and leaves
  the logger quieter than the operator asked for; the numeric arm took any
  digit run, so `RECOVERAGE_LOG_LEVEL=9999` started a server whose every record
  sat below the threshold. The start banner, the request lines and the health
  transitions were all gone, and `recoverage config` printed
  `log_level=Level 9999` as though the level had been asked for by name. A
  number is now read through the same `logging.getLevelNamesMapping()` table
  the names come from, so `0`, `10`, `20`, `30`, `40` and `50` are what the
  numeric arm accepts, and anything else is a startup error naming the variable.

- **An `assert` guarded the WSGI application lookup and the smoke test's
  sample document, and `python -O` strips both.** The request handler would
  have handed `wsgiref` a `None` application, and the smoke run would have
  probed a server built from a document that was never written. Both are
  explicit failures now, and `S101` is on outside the test suite, where
  `assert` is the mechanism a test is written in.

- **A symbol written right to left read in the wrong order.** Every name on
  the dashboard comes from a PE image, so a target whose symbols are Arabic or
  Hebrew is a document the reader can have, and both surfaces laid such a value
  out against the page's own left-to-right direction: the name was reordered
  against the numbers and punctuation beside it, and a metadata cell or a
  function-list row filled the wrong way round. A value that stands alone in a
  cell now takes its own direction, and one interpolated into a sentence of the
  page's copy is isolated from it. Potato Mode's footer stamp also carries the
  instant in ISO 8601 beside the fixed-pattern text, so a reader's own tooling
  can re-render it in their locale.

- **Two regens of the same project running at once could interleave their
  writes.** A rebuild is convergent, so a second run after the first finished
  ends in the same state, but the writer replaces each `coverage-<target>.toml`
  whole: a second run truncating one the first is halfway through left a
  truncated document, which the dashboard reports as a corrupt db rather than
  as a concurrent rebuild. The in-process lock and the `Idempotency-Key` ledger
  live in one server's memory, so neither could see a `recovery regen` run at
  another terminal beside a running dashboard, or a cron job over the same
  tree. The pipeline now holds an advisory lock (`.recoverage-regen.lock`) in
  the coverage directory for its length; `recoverage regen` exits 1 with a
  message naming the holder, and `POST /api/regen` answers the same 429 body
  the in-process lock sends and counts it as a refusal rather than a failure.
  The lock is held on an open descriptor, so a regen that is killed releases it
  instead of blocking every regen after it.

- **`retry_after` in a 429 body and the `Retry-After` beside it could
  disagree.** Every limit the server reports now puts the header's own whole
  number of seconds in the JSON, and the key is an integer wherever it
  appears. The regen cooldown sent a rounded float (`4.2`) beside a ceiled
  header (`5`), so a client that read the body waited 4.2 seconds and was
  refused again by the cooldown it had just been told about; the lock and the
  event-stream cap sent the same value as a float the header spelled as an
  integer, leaving a client reading the key to handle both types.

- **A `/bytes` refusal for an impossible file offset carried no reason.** The
  negative-file-offset guard answered `{"error": "offset beyond section
  bounds"}` with an empty `detail`, the one answer in that endpoint a caller
  could not act on. It now names the section and the offset the document
  carries, like the two bounds refusals beside it.

- **Potato Mode's search ignored the address it had just printed.** The cell
  panel renders an address padded to eight hex digits, and the grid's search
  matched only the unpadded `vaStart` spelling a `.text` cell stores, so for a
  target whose functions sit below `0x10000000` a reader who copied the
  address off the page highlighted nothing. It now matches both spellings, as
  the functions view and the API's `?search=` already did.

- **A section name carrying a Unicode line separator broke the Markdown
  export's table.** `recoverage export --format md` escaped `|`, CR and LF in a
  section or target name, but not U+2028 or U+2029, which are the line
  terminators a Markdown reader breaks on. One such name turned a single table
  row into two, so the export rendered ragged and the second row read as a
  section that does not exist. Those two are folded to a space now, beside the
  CR and LF they were missed by.

- **A malformed `Content-Length` was read as no `Content-Length` at all.** A
  header the ASCII parse refuses (`1_0`, a non-ASCII digit run, a negative or
  a non-numeric value) fell through to the unframed read, so the request was
  answered on the JSON it happened to contain rather than on the framing it
  was sent in, and the endpoint's rejection named the wrong thing. It is now
  refused as a malformed body with the connection closed, the same answer a
  bad chunk-size line or a body cut short of its declared size already gets.

- **`recoverage --no-color` exited 2 with `Missing command` instead of serving
  the dashboard.** The group flags are documented as accepted before the
  subcommand, but the default-command rewrite only fired on a bare argv, so the
  flag alone had no subcommand to attach to. A command line carrying nothing
  but group flags now serves, while `--help`, `--version` and every spelling
  that names a subcommand keep click's own answer.
- **`--allow-remote` and `--cors` could not be switched off from the command
  line.** Both read a `RECOVERAGE_*` variable as their default, and the
  documented precedence is that a flag on the command line always wins, but
  neither had a spelling that passed `False`. `--no-allow-remote` and
  `--no-cors` turn them back off against an exported variable.
- **A static asset fetched with no shared encoding carried no validator.**
  `app.js`, `style.css`, `print.css` and `favicon.svg` are documented as
  `no-cache` with a strong `ETag`, and a client sending `Accept-Encoding:
  identity` (or naming no encoding the server offers) is answered by bottle's
  `static_file`, which sends neither header: it got heuristic freshness and a
  full body on every load. That path now mints the `identity` tag, answers a
  matching `If-None-Match` with a 304, and sends `Vary: Accept-Encoding`.
- **The rebuild advice was printed twice in the database error of `stats`,
  `export` and `check`** when rebrew's own message already ended with it.
- **`recoverage export --format md` and `--format json` reported a failed
  write as a traceback.** Only the CSV arm caught the OSError a full disk, a
  quota or a closed pipe raises, and named how many rows landed before the
  output was truncated. The other two arms let it escape, so a redirected
  `export --format md > out.md` on a full disk left the operator with a
  truncated file and a stack trace and nothing naming the operation that
  failed. All three formats report it the same way now, and a broken pipe
  still reaches the `export | head` handling rather than being reported as a
  disk that is not full.

- **`recoverage export | head` could exit with a traceback instead of 1.** The
  handler for a closed pipe repoints stdout at `/dev/null` so the
  interpreter's final flush stays quiet, and the `open` of that file sat
  outside the suppression that already covered the `dup2` and the `close`
  beside it. On a host that cannot open `/dev/null` the OSError escaped the
  handler and replaced the exit status: the one report that existed to be
  clean was the one that raised.

- **`GET /api/targets/<target>/functions` ordered the whole match set to
  answer one page.** The page is a window on the sorted rows, so the endpoint
  now selects the `offset + limit` rows it serves instead of sorting every
  match and discarding all but the page, and the sort column is resolved once
  for the list rather than per row. A search keystroke against a 6000-function
  target went from 3.3 ms to 2.1 ms, and an unfiltered page from 1.5 ms to
  0.7 ms. Potato Mode's function table takes the same resolved key.
- **Potato Mode folded every function to build a highlight set the functions
  view never renders.** The grid is what dims the cells whose function
  matched; `?view=functions` prints the matched rows in full, so the pass was
  pure waste on the one view that does not draw a grid.
- **The shipped stylesheet did not match `web/`.** `src/recoverage/assets/style.css`
  is a build output committed to the tree, and the committed copy had drifted from
  what `make web-build` produces from the same sources under the pinned Tailwind:
  its theme layer was missing `--font-mono` and `--shadow-glow`, both declared in
  `web/app/index.css`. `make build` regenerates the file and
  `make check-bundle-clean` fails on the difference, so the dashboard served CSS
  that no longer came from the source it is built from. The committed copy is the
  rebuilt one.
- **`make build` would have packaged a stray file out of the asset directory.**
  The wheel's package data is the glob `assets/*` and Vite cannot police that
  directory (`emptyOutDir` is off, because it also holds the hand-written
  `index.html`, `print.css` and `favicon.svg`), so anything left in it rides into
  the wheel. The build now refuses a directory holding anything other than the
  five shipped assets, and one missing from it, before `uv build` runs.
- **`make -j all` ran the gates against a half-written tree.** Every target shares
  one `.venv`, one `node_modules` and one `dist/`, and `all` chains work that
  writes to all three in the order it declares them, but make orders a
  prerequisite list under `-j` by nothing. The Makefile is now `.NOTPARALLEL:`.
- **The index page rendered every README link as a 404, and the Potato Mode
  screenshot never rendered at all.** `README.md` is the wheel's long
  description, so it is the project page, and every target in it was relative
  (`docs/mascot.png`, `NOTICE`, `../rebrew`): a target that resolves against
  the repository on GitHub resolves against `pypi.org/project/recoverage/` on
  the page that ships the package. All of them are absolute URLs now. The
  Potato Mode image pointed at `docs/recovery_potato.png` where the file is
  `docs/recoverae_potato.png`, so that screenshot was broken in both places.
  `tests/test_build.py` holds every target in the README: none relative, and
  every repository URL naming a file this commit has.
- **The wheel's metadata named no author and the license named no holder.**
  `pyproject.toml` declared no `authors`, so the index page listed the package
  as authored by nobody, and the MIT `LICENSE` the wheel and the sdist carry
  read `Copyright (c) 2026` with nothing after it, a notice that grants its
  permission to no one. Both name the project's author now, and the two are
  held against each other by `tests/test_build.py`.
- **`recoverage serve` exited on a `TypeError` before it bound a port.** The
  command passed the raw `--cors-origin` flag to the security configuration
  instead of the resolved allowlist, and the flag is `None` whenever it was
  not given, so every `serve` raised `TypeError: 'NoneType' object is not
  iterable`. Where a flag was given it was not the list either: an allowlist
  named only by `RECOVERAGE_CORS_ORIGIN` was never installed, so the server
  came up with an empty one and refused precisely the reads the entry was
  written for. `serve` and `recoverage config` now install and report the same
  resolved list.
- **`serve` installed the raw `--cors-origin` list as the request-path
  allowlist, so an origin the page actually sends was refused by the entry
  written to allow it.** The request path normalizes the `Origin` it is given
  (host lowercased, scheme-default port dropped) and compares it to the
  installed list, but the installed list was the operator's spelling: a host
  written `http://App.test` and one written `http://app.test:80` both stored
  an entry no browser ever emits. `serve` now installs the resolved,
  normalized allowlist, the same one `recoverage config` and the startup
  banner already reported, so all three name the list the matcher holds.
- The failed-token throttle's 429 carried the wait only in the `Retry-After`
  header. Every other refusal the server rate-limits (the regen cooldown and
  lock, the event-stream cap) puts `retry_after` in the JSON envelope as well,
  so a client reading the documented error contract gets the same field
  whichever limit it hit, with one value in both places.
- **The dashboard printed timestamps as the wire spells them.** `updated_at`
  and `verified_at` were shown as the raw ISO string the coverage document
  carries, which is a wall time in the writer's format and zone; they are now
  rendered in the reader's own locale and timezone, and a stamp no date engine
  can parse comes back unchanged rather than as "Invalid Date".
- **Several served counts were printed with `String()`**, where the rest of the
  dashboard groups digits the reader's locale groups them: the integer readings
  in the data inspector, a function's size and blocker delta, the verify diff
  line and register deltas, and the search-status match count.
- `RECOVERAGE_ALLOW_REMOTE` set against a loopback `RECOVERAGE_BIND` does
  nothing, and said so nowhere: an operator who exported it expecting a
  reachable dashboard got one only that machine reaches, and the only clue was
  a refused connection. `serve` and `recoverage config` now warn, beside the
  CORS warnings they already print.
- **A retry of `POST /api/regen` could run a second full rebuild.** The
  `Idempotency-Key` ledger was consulted before the regen lock was taken, so a
  duplicate that arrived while its predecessor was still running saw no entry
  and reached the pipeline after the predecessor released it. The cooldown
  could not catch it either: it counts from the previous run's start, and a
  regen runs for minutes, so it had long expired. The key is now read again
  under the lock, so claiming it is atomic with the run, and a retry of a
  completed regenerate is answered with `Idempotent-Replay: true` instead of
  rebuilding the documents a second time.
- **`make build` stamped a sdist with the wrong date, or crashed, when
  `SOURCE_DATE_EPOCH` was not plain ASCII digits.** The value was checked with
  `str.isdigit`, which accepts every Unicode decimal digit and every
  superscript: a run of Arabic-Indic digits pasted through a non-ASCII locale
  parsed as a different epoch and stamped every archive member with it, and a
  superscript digit raised out of `int()` as a traceback instead of the
  refusal. The stamp is now parsed as the ASCII decimal run it is required to
  be, matching how every `RECOVERAGE_*` integer is read, and a value past
  CPython's conversion limit is refused rather than raising.
- **Clearing a criterion in Potato Mode's function list dropped the reader back
  into the grid.** The `[Clear]` link beside the status note, and the topbar's
  `[Clear search]`, both built their href without `view=functions`, so clearing
  the criterion that narrowed the list also navigated out of the list. The
  topbar's `[Clear search]` also discarded a status filter, quietly widening a
  list the reader had narrowed. Every link inside the function list now carries
  the view, and the clear-search link carries the status criterion like the two
  forms beside it.
- **Two Potato Mode controls answered to the same keyboard shortcut.** The
  Stub filter pill and the search box both wrote `accesskey="s"`, and a
  browser resolves a duplicated letter to the first control in the document,
  so one of them had no shortcut while showing the same `s` as the other.
  Every letter is now claimed once, in document order, and a control that
  loses a claim takes none. The footer also prints the shortcuts the page
  actually handed out, which were previously on the page only as attributes.
- **The code modal had two focusable regions under one name.** Its body and
  the `<pre>` inside it each declared a `region` labelled the same, so
  keyboard focus stopped twice on the same text and a screen reader read the
  same line twice. The body keeps the region; the `<pre>` hands it over.
- **A copy button's outcome was not in its accessible name.** The visible
  label flashes `Copied!` for a second, so a voice-control user saying "click
  Copied" had no name to match. The outcome now joins the name as well as
  the live region.
- **The 401 page announced a table before its message.** The one-cell table
  that centres the "access token required" text carried no
  `role="presentation"`, the one every layout table in Potato Mode already
  carries.
- The legend's colour swatch in the SPA is `aria-hidden`, as the identical
  swatch in the stats strip already was.
- **A regen was refused on macOS and Windows for a mismatch that did not
  exist.** `RECOVERAGE_DB` and the directory rebrew writes to were compared as
  path strings, and on the two filesystems that ignore case by default
  `/proj/DB` and `/proj/db` are one directory under two spellings, so the guard
  exited 2 and the only way out was to respell the variable. The comparison asks
  the operating system which directory a path names, and is still exact on a
  case-sensitive filesystem.
- **A source file's `Content-Type` depended on the host.** `/src/<file>` read
  its type from the machine's mime database, so a `.c` file arrived as
  `text/plain` on Linux (which ships an entry for it), as whatever the Windows
  registry holds, and `.def`/`.inc`/`.asm` as `application/octet-stream`, the
  one answer that says "download me" for a body the route had just decided was
  text. The type now follows the same suffix set that decides a file is text,
  so it is the same on every machine and cannot disagree with the compression
  decision. An `.xml` file was the one suffix the two tables disagreed on: the
  type table named it and the text set did not, so it was served untyped and
  uncompressed while every other named suffix was neither.
- `--port 0` could publish a port the listener then failed to bind. The probe
  that resolves the ephemeral port took whichever address family the resolver
  listed first, while the listener took IPv6 only when every answer was IPv6,
  so on a dual-stack host the port came off the IPv6 socket and the AF_INET
  listener then failed on it. One definition of the family is now read by both.
- **Potato Mode reported a near-perfect match as a perfect one.** A function's
  code-similarity (both the function row and the latest `rebrew verify` record)
  is a 0-1 fraction, and the dashboard renders it through the flooring helper
  every other percentage goes through. The two Potato Mode detail rows
  formatted it with a bare `%.1f`, which rounds to nearest and rounds up: a
  99.99% match printed as `100.0%` beside a function that is not an exact
  match, while the dashboard beside it showed `99.9`. Both now floor, so the
  two views of one function cannot disagree, and a stored value that is not a
  finite number is left alone rather than formatted as `nan%`.
- A chunked request body whose trailers were cut off mid-section is now refused
  as a malformed framing instead of being served. The reader treated the end of
  the input where the trailer section's final CRLF was due as the end of the
  trailers, so a truncated message was answered `200` with a body whose framing
  the reader knew was incomplete, and whatever the client sent next was read as
  the rest of it. Every other read in that reader already refuses a short
  input; the trailer loop was the one that did not.
- **One client could lock every other client out of a token-protected
  dashboard, and a verified request handed a guesser a fresh allowance.** The
  failed-token window behind the 429 was one deque for the whole process, and
  any successful authentication emptied it. Ten wrong tokens from anyone
  answered 429 to the operator for the rest of the window, so an unauthenticated
  peer could keep the dashboard unreachable by never stopping, and on a network
  bind the operator's own page loads reset a guesser's count on another host
  without bound. The window is keyed on the requesting peer now, and a verified
  request clears only that peer's.
- **A file in the project tree could run as a page on the dashboard's own
  origin.** `/src/*` and `/original/*` are served with the content type guessed
  from the file's own suffix, so an `.html` or `.svg` anywhere under `src/` was a
  document the browser rendered at the dashboard's origin, under a policy that
  allows inline script, with the auth cookie riding along on its same-origin
  requests. Both paths are answered under a `sandbox`ed, `default-src 'none'`
  policy now; the files are otherwise unchanged.
- **One bad cell in a verify row took the whole Potato Mode detail panel down.**
  A `similarity` that was not a number made the `× 100` and the one-decimal
  format raise, which escaped as a 500; a boolean there rendered as a real
  100.0% match. The row is omitted instead, which is what the functions view
  already did with the same value.
- **A cell's parent link in the dashboard went nowhere.** `parent_function` is
  the NAME rebrew gives the function a data or thunk block belongs to, and the
  panel printed it as if it were an address: the link read `0X_FUNC_A` and
  every click answered "no block covers 0X_FUNC_A". It now shows the name and
  jumps to the function's own block, resolved through the search index the
  search box already holds; a parent the index does not carry is shown as text
  rather than as a link that leads nowhere.
- **Searching the dashboard for an address matched nothing.** The search index
  carries each address as a hex string, and the search folded it through the
  hex formatter, which reads a string as a string: `0x10001000` was compared as
  `0X0X10001000`. The box now folds the decimal and the hex spelling, the two
  columns `/api/targets/<target>/functions?search=` folds beside the name and
  the symbol, so a term that lists a row through the API highlights it here too.
- **A coverage document with an mtime outside the calendar took the freshness
  surfaces down with it.** The mtime is filesystem input, so a restored tree, a
  bad RTC, a `touch -d` or a FAT volume can carry a stamp past the last year
  `datetime` can name (`os.utime` writes a year-10000 stamp on any Linux host).
  Converting one raised `ValueError`, which turned `/api/health` and Potato
  Mode's footer into a 500 over a perfectly readable coverage directory. The
  stamp is now clamped to the representable range, and the extreme renders as
  the extreme.
- **The dashboard's copy of the target binary survived a rebuild.** The byte
  panes download the original DLL once per target and slice it locally, and the
  download was remembered by path alone. A `rebrew build-db` after a recompile
  rewrites that file under the same path and announces itself with a
  `db-updated` frame, which moved neither the path nor the target id, so the
  cached bytes stayed the previous build's for as long as the tab was open:
  the hex and disassembly panes read one build while `/asm` and `/bytes`, whose
  server-side caches the rebuild does clear, served the next. The download is
  now remembered per build as well as per path, so a reload frame refetches it.
- **A chunked request body was framed by a number `int()` widened.** A chunk
  size of `1_0` is 16 to `int(x, 16)`, which also reads the `_` separator, so
  the body reader consumed 16 bytes of a connection it had no framing for and
  left the rest of the stream to the next request on a keep-alive socket. The
  size line takes the same ASCII-only parse as every other request-supplied
  number, and anything else is refused as malformed with the connection closed.
- **`serve` opened a browser tab at a dead port when a startup step failed.**
  The database watcher and the cache warm-up thread start after the deferred
  browser opener is armed, and both are `Thread.start`, so a process that is
  out of threads raised between the two and unwound past the block that cancels
  the opener. Half a second after the traceback a tab opened on a port nothing
  was listening on. Every startup step now runs inside that block, so a start
  that never reached the listener never pops a tab.
- **`recoverage export --format csv` unwound on a failed write, leaving a
  truncated file and a closed stdout.** The redirect a user is looking at is
  the file being written, so a failure part-way through (no space left, a
  quota, an unreachable mount) left a half-written export with a raw traceback
  and nothing saying the file was cut short; the encoding wrapper this path
  builds also owns stdout's buffer, and leaving it attached on the failure path
  closed the real stdout. The command now reports how many section rows landed
  out of how many, exits 1, and always detaches the wrapper.
- **`serve --port 0` reported port 0 everywhere it printed the port.** Port 0
  is the documented floor and means "bind a free port", but the banner, the
  `config` block and the URL handed to the browser all named the 0 that was
  asked for, so the browser opened a tab nothing answers on and
  `/api/health`'s `config.port` was not a port the listener held. The port is
  now resolved from the OS before the listener binds, and every reader of the
  value reports the one that was bound. `recoverage open --port 0` is refused
  with exit 2 instead, naming the banner that holds it: the command has no way
  to know which free port a server running elsewhere picked.
- **An address in a section whose cells are not loaded yet was reported as
  unmapped.** A search hit, an assembly operand or a parent link pointing into
  a sibling section switched to that section and then answered "no block
  covers it", because the map had no cells to locate the block in. The section
  is fetched and the jump completes when its cells arrive.
- **A regenerate that finished said nothing.** The dashboard showed
  "Regenerating..." while the pipeline ran and then went silent, leaving a
  reader to tell a completed rebuild from a failed one out of the map's own
  repaint. The success is now stated; a failure still holds its line until
  something replaces it.
- **A Potato Mode line could start with a combining mark.** The detail panel
  and the disassembly pane hard-wrap their text at a fixed column count, and
  the wrap landed between a character and a combining mark that followed it,
  moving the accent onto the first character of the next line. A value spelled
  NFD (what a macOS-side tool writes into a coverage document) is one code
  point longer than the precomposed spelling and hit it; the wrap now keeps
  the two together.
- **A dropped `db-updated` event was logged identically for every wedged
  dashboard.** The warning named the queue depth and nothing else, so N stalled
  event-stream clients produced N indistinguishable lines and no way to tell
  which tab to reload. The line names the peer the frame was dropped for.
- **The rejected-`Host` and rejected-token audit lines interpolated
  `REMOTE_ADDR` raw** while every other untrusted argument in the package's log
  calls is control-char escaped. A reverse proxy that folds a header into
  `REMOTE_ADDR` made it as forgeable as `Host` on the very lines an incident
  investigation reads.
- **`make shell-lint` failed on the tree it was meant to gate.**
  `tools/ci_clone_rebrew.sh` declares its dialect to shellcheck now, so the
  array and `pipefail` below the header stop reading as an unknown shell
  (SC2148) and the `lint` job's shell gate passes.
- **A Linux CI job ran on a moving runner image.** Every job named
  `ubuntu-latest`, which follows the runner fleet, and the image is where the
  two linters the tree pins no version of come from (`shellcheck` and
  `yamllint`) as well as `diffoscope`. The jobs name `ubuntu-24.04` now, and
  `tests/test_supply_chain.py` fails a return to the floating label.
- **A reproducibility failure in the `build` job said only that the artifact
  differed.** The step called `diffoscope`, which the runner image does not
  ship, and swallowed the resulting `command not found`, so the one failure
  that needs a diff produced none. It prints both hashes now and adds
  diffoscope's breakdown where the image carries it.
- **The Regenerate button minted a fresh `Idempotency-Key` on every request,
  so a retry re-ran the whole pipeline.** The key was generated inside the
  fetch helper, which made every attempt a new logical operation to the
  server's ledger. A response lost on the way back (the run is minutes long)
  therefore cost a second full catalog + build-db when the reader clicked
  Reload again. The key is now minted once per click and the request is
  re-sent once on a transport failure with that same key, so the server
  answers the re-send from the ledger instead of running the pipeline again.
- **A `/api/targets/<target>/data` build killed mid-flight left its
  single-flight claim registered for the life of the process.** The claim is
  released in the building thread's `finally`, and a thread killed between
  the claim and that `finally` never released it, so every later request for
  that key waited the full 30 seconds on an event nobody would ever set,
  rebuilt the payload anyway, and the entry never drained. A claim now carries
  the instant it stops being answerable: it is dropped on the next checkout
  of the same key, and the request that finds an expired one takes the build
  over rather than waiting on it.
- **The rebuild advice named a command that does not have to run.** `rebrew
  build-db` runs the catalog analysis in process, so the `--help` prerequisites
  line, the database-error hint in `stats`, `export` and `check`, and the 503
  message the server logs for a coverage directory with no document told an
  operator to run `rebrew catalog && rebrew build-db` first. All three now name
  `rebrew build-db` alone, which is what writes `db/coverage-<target>.toml`.
- **`POST /api/targets/<target>/functions` never answered over a real
  connection.** The body reader drained the request to EOF whatever
  `Content-Length` said, and under the serving stack `wsgi.input` is the
  socket's buffered reader, so a read past the last declared byte blocked until
  the client hung up. A client that sent its body and waited, which is every
  HTTP client, waited for the socket deadline (120 s) and then got its answer.
  A framed body is now read to its declared length.
- **`recoverage regen` wrote to a directory the dashboard never reads.**
  rebrew resolves the coverage directory from `rebrew-project.toml` alone and
  has no environment override, so with `RECOVERAGE_DB` set the regen rewrote
  documents under `./db` and then reported `Done` while `stats`, `export`,
  `check` and `serve` read the other directory. A regen whose output the
  served directory would not pick up is now refused with exit 2, naming both
  directories. `regen` also names the directory it wrote into, and how many
  documents that was, rather than reporting a bare `Done`.
- **`RECOVERAGE_CORS_ORIGIN` accepted entries no browser could send.** The
  allowlist validated through the same reducer that reads a request `Origin`,
  and that reducer drops a path and synthesizes a missing scheme: the operator
  wrote `http://localhost:5173/foo` or a bare `notaurl`, the server stored
  `http://localhost:5173` and `http://notaurl`, and the mismatch surfaced as a
  browser refusing a read rather than as startup refusing an origin. A path, a
  query, a fragment, a non-HTTP scheme, userinfo, whitespace or a non-numeric
  port is now the exit 2 the documentation already promised.
- **The "`--cors-origin` has no effect without `--cors`" warning was
  unreachable.** Both `serve` and `recoverage config` passed the installed
  allowlist, which is empty whenever CORS is off, so the arm that needed it
  could never fire. Both now pass what the operator wrote.
- **`--port` and `--min-coverage` accepted spellings their environment
  variables refuse.** Click's `INT`/`FLOAT` run the value through `int()` and
  `float()`, so `--port 1_0` opened port 10, `--port ٤٠٩٦` opened 4096, and
  `--min-coverage inf` was a threshold no percentage satisfies. Both flags are
  now held to the floor `RECOVERAGE_PORT` already had, so a non-ASCII digit,
  a `_` separator, `inf` and `nan` are the same exit 2 whichever source the
  number came through.
- **A chunked request size line was read with `int(x, 16)`.** That takes
  digits from every Unicode Nd set and reads `_` as a separator, so a chunk
  line the framing does not allow was accepted as a length and the decoded
  body disagreed with what the client sent. It goes through the same
  `parse_ascii_int` as every other request-supplied number.
- **A request the HTTP layer refused left no trace in the server log.** An
  over-long request line, a malformed one, an unsupported version, or headers
  past the limit are all rejected before a route exists, so nothing downstream
  logged them; the stdlib wrote them to stderr in its own format, with no level
  and no timestamp the server's log uses. A client stuck in a rejection loop
  was invisible to an operator reading the server's own log while the rejection
  reached the client. These are now WARNING lines on the `recoverage` logger
  naming the peer address.
- **A coverage percentage no longer rounds up to "complete".** The per-section
  figure was rounded to 2 decimal places, so 999,997 of 1,000,000 covered bytes
  was served as `coverage_pct: 100.0` by `/api/targets/<target>/stats`, printed
  as `100.0%` by `recoverage stats` and Potato Mode, and quoted as `100.00%` by
  `recoverage check` on a project with three bytes still unmatched. It is now
  floored, the way rebrew's own match figures are, so the section row, the
  summary and Potato's header are the same number and none of them claims a
  build is finished before it is. `recoverage stats` also floors the function
  match line for the same reason (2809 of 2810 functions is 99.96%, not
  100.0%).
- **A section declaring a negative column count no longer hangs the dashboard.**
  The coverage map sized its lattice from the document's `columns` value with no
  lower bound, so a negative count (or a wrapper too narrow to fit one cell)
  produced a zero-column grid whose cell-by-cell walk never advanced, freezing
  the tab. The lattice is now at least one column wide.
- **`serve` no longer opens a browser tab at a port nothing is listening on.**
  The deferred opener is now cancelled on every way out of the listener, not
  just a bind failure and a Ctrl+C: any other exit (an out-of-range address, a
  server with no application installed) left the timer armed, so half a second
  after the failure the opener fired on its own.
- **`/api/health` no longer reports a rebuild that is not running.** A
  `KeyboardInterrupt` (or any other `BaseException`) out of the regen pipeline
  unwound past the arms that close the `regen` counters, and `in_flight` is a
  gauge nothing closes again, so the block read 1 for the rest of the process.
  The run now closes its own counters on that path and the interruption is
  logged with the elapsed time.
- **A broken Pygments install no longer takes the Potato page down with it.**
  Only the `find_spec` probe was guarded, so a distribution present on the path
  but unloadable raised out of the import and answered a raw 500 for a page
  that renders perfectly well without colour. The pane now renders plain and
  one warning names the install to fix.
- A dropped `db-updated` frame is a WARNING rather than a debug line. It is the
  only notice a client gets that the coverage documents moved, and the client
  it was dropped for goes on rendering the previous build.
- **The committed dashboard bundle matches `web/` again.** `style.css` still
  carried the pre-phosphor `--bg-grad-1`/`--bg-grad-2` values and `app.js` a
  Highlight.js grammar from before the accent change, so `make build` (and any
  `make all`) rewrote both and `make check-bundle-clean` failed on a clean
  clone. Both files are regenerated from the current sources; the rebuild is
  byte-identical across runs, so the staleness was a missed commit rather than
  a drifting build.
- **A CORS preflight no longer 401s on a `--token` server.** A browser sends
  no credential on the preflight handshake, so the token gate answered 401 to
  every one of them and a browser aborted before sending the request: the
  `--cors` + `--token` combination the API documents could not be used at all.
  The handshake now passes the gate. It reads nothing (it answers from the
  empty `OPTIONS <path>` catch-all), a bare `OPTIONS` stays gated, the request
  the preflight precedes is still authenticated, and an exempt preflight does
  not clear the failed-token window.
- **A deeply nested batch lookup body no longer answers 500.**
  `POST /api/targets/<target>/functions` caught the two ways a body fails to
  parse (bad UTF-8, bad JSON) and reported them as a 400, but `json.loads`
  also raises `RecursionError` on nesting, one frame per bracket. The 64 KiB
  read cap bounds the body, not the depth inside it: `{"vas": [[[...` nests
  past the limit in a body under a kilobyte. The decoder running out of stack
  became an unhandled exception and a 500. It is a parse failure like the
  other two and now answers the same 400.
- **Potato Mode refused a source root it could not contain, on every platform.**
  A `paths.sourceRoot` that was anchored (`C:src`, `C:/Windows`, `\Windows`) or
  carried a parent hop (`../..`) replaced the containment base outright, so the
  `is_relative_to` check that guards the C-source read passed on whatever the
  document named. Stripping a leading `/` is a POSIX assumption, so on Linux
  those spellings were ordinary relative names and were refused anyway: the
  guard answered for its host rather than for the document. The source root now
  takes the same plain-relative rule as the file name under it, and an empty
  one (which would have made the whole project directory the source tree) is
  refused too.
- **The fallback source and original-DLL paths no longer lowercase the target
  id.** rebrew names the tree `src/<target>` and `original/<target>.dll` with
  the target's own spelling, so a lowercased request resolved only on a
  case-insensitive filesystem: a mixed-case target showed its sources and
  disassembly on macOS and Windows and 404'd on Linux. Documents that name
  `paths.sourceRoot` or `paths.originalDll` (every current build) are unaffected.
- **`--no-color` is accepted after the subcommand too.** It was declared only
  on the root group, so `recoverage stats --no-color` died with "No such
  option" (exit 2) while `recoverage --no-color stats` worked. Every command
  now carries the flag, in the position all the other flags use.
- **`recoverage open` exits 1 when no browser could be launched.** It reported
  success on a headless machine where `xdg-open` is missing and the fallback
  found nothing, which is the run a container entrypoint does.
- `recoverage config` now ends the way `serve` ends: a non-loopback
  `RECOVERAGE_BIND` without `RECOVERAGE_ALLOW_REMOTE` exits 1, and the CORS
  warnings go to stderr after the settings. A preflight that exited 0 for a
  configuration `serve` refuses is a deployment that finds out at boot.
- The function list's memoized `total` cannot outlive the build it counted. A
  `rebrew build-db` committing while the endpoint was loading its snapshot left
  the pre-rebuild count filed under the post-rebuild fingerprint, and every
  later `/functions` request answered that number until the next rebuild.

### Removed

- VanJS, the deferred `detail.js` split, and the vendored Highlight.js blobs.
- The six duplicate pill-cap images in `recoverage.potato`
  for `FILTER_ACT_L`, `FILTER_ACT_R`, `FILTER_ACT_MID`, `FILTER_INACT_L`,
  `FILTER_INACT_R`, `FILTER_INACT_MID`). A filter pill and a section tab are
  the same widget painted from the same palette pair, and the two sets were
  byte-identical strings built twice, so the filter pills take the section
  tabs' `ACTIVE_L` / `ACTIVE_R` / `ACTIVE_MID` and `INACTIVE_*` instead. A
  rendered page is unchanged. Anything importing the `FILTER_*` names reaches
  for `FILTER_OPTS`, which is now the one place the pills are spelled.
- `.scratch_a`, a truncated second copy of the dashboard bundle left in
  `src/recoverage/assets/` by an interrupted build. It is in neither
  `BUNDLE_ASSETS` nor anything the server reads, and `pyproject.toml`'s
  `assets/*` glob is a glob, so the 63 KB rode into every wheel built from the
  tree. The `make build` asset check and `tests/test_build.py` both refused the
  tree over it, so `make build` could not run at all.

### Security

- The auth cookie is now `Secure` on any request that arrived over TLS, and
  every response to one carries `Strict-Transport-Security`. The cookie was
  written without the flag whatever the connection was, so on a deployment
  that answers both `http://` and `https://` the token rode along with every
  plaintext request to the same host, and a browser was never told to prefer
  TLS for the next one. Both are read off the request (`wsgi.url_scheme`, or
  `X-Forwarded-Proto` behind a TLS-terminating proxy), so the loopback install
  the bundled listener serves is unaffected: a fixed `Secure` there would stop
  the cookie being stored at all.
- `POST /api/regen` no longer reads an `Origin` header that arrived empty as
  the header's absence. The same-origin check fails open on an absent Origin
  because every non-browser client omits one, and a blank value took that same
  path, admitting a privileged POST on the strength of the one header that
  should have named it. No browser sends a blank Origin, so a present but
  empty one is refused with the other cross-origin requests.
- The batch function-lookup endpoint bounds the request body BEFORE reading
  it. Bottle's own body reader drains the whole declared `Content-Length` into
  memory (and past 100 KiB into a temporary file on tmpfs) before a handler
  sees any of it, so a request declaring a gigabyte cost that gigabyte before
  the endpoint's 64 KiB cap could apply. The declared length is now compared
  first, a chunked body is decoded under the same cap, and every refusal
  answers `Connection: close`.

## [3.0.0] - 2026-09-28

### Added

- **`recoverage` on its own starts the dashboard.** Invoked with no
  subcommand it runs `recoverage serve` with the default settings, so in a
  rebrew project directory it is one command instead of two. The subcommand
  spelling is unchanged, and any argument at all (`recoverage --help`,
  `recoverage serve --port 9000`) keeps its current meaning.

### Breaking

- **The required `rebrew` is 2.16.0.** Recoverage reads and writes the coverage
  documents through `rebrew.coverage_toml`, which no earlier release ships, so
  an older rebrew can neither write a document nor parse one. Installing rebrew
  from a package index rather than a sibling checkout now needs that release.
- **The dashboard reads rebrew's clear-text coverage TOML, not
  `db/coverage.db`.** Run `rebrew build-db` to write `db/coverage-<target>.toml`
  beside the database; the dashboard reads those documents and nothing else.
  `RECOVERAGE_DB` now names the directory holding them rather than a
  `coverage.db` file, and a directory that holds no `coverage-*.toml` is the
  503 the dashboard used to report for a missing database. Two served values
  change with the storage: `/api/targets/<target>/data`'s `db_version` is the
  document's own format version (`"1"`), and `known_schema` lists the format
  versions this build can read (`["1"]`) instead of the SQLite schema numbers.
  Every other route, status code, field name and value is unchanged —
  `/stats`, `/functions`, `/functions/<va>`, the batch POST and `/potato` are
  byte-identical against the same project.

## [2.1.0] - 2026-09-28

### Changed

- **Schema v11 is accepted.** Current rebrew stamps `db_version` `"11"`.
  The `cells` table is `WITHOUT ROWID`, keyed by
  `(target, section_name, start)`, and no longer has an `id` column.
  Databases stamped `"3"` through `"10"` stay servable. A database whose
  stamp is not `"11"` is migrated with `rebrew build-db --force`.
- **A broken `rebrew-project.toml` is reported instead of ignored.** A file
  that is present but not valid TOML used to be skipped, and the dashboard
  then opened `db/coverage.db`, which can be a different database than the
  one the file named. Commands that read the database now exit 2 with the
  parse error, and a request answers 503. A missing config file still uses
  `db/coverage.db`. Setting `RECOVERAGE_DB` still selects that file.

## [2.0.0] - 2026-09-27

### Added

- **The type checker runs in CI.** `mypy` is a dev dependency and
  `make type-check` gates `src/` and `tools/` at `strict`, three checks off
  with their reason in `pyproject.toml`. The annotations were already there
  and nothing checked them; wiring the gate also fixed what it found, from a
  metrics route row typed `dict[str, int]` that stores a float to a
  `HTTPResponse = cast(Any, bottle.HTTPResponse)` alias that made the
  response helper uncheckable.

- **`make build` builds the wheel and sdist reproducibly.** The distribution
  is stamped with the commit's own date and a fixed locale and timezone, and
  the sdist is normalized (mtimes, owner, permissions, entry order, gzip
  header), so two builds of one commit produce identical artifacts. Build
  through the target rather than a bare `uv build`; `make build
  SOURCE_DATE_EPOCH=<unix seconds>` overrides the stamp. The build backend is
  pinned in `build-constraints.txt`, `dist/` is cleared first so an artifact
  from an earlier version cannot ship beside a new one, and CI builds the
  distribution twice and diffs it.
- **`/api/health` reports the rebuild pipeline and live-reload saturation.**
  `regen` carries runs, failures, refusals, in-flight count, and the last run's
  duration: a regen takes minutes, so the per-request counters could show one
  request in flight without saying it was a rebuild, or how long the last one
  took. `streams` carries connected event-stream clients against the cap that
  answers 503 to the next one, plus whether the poller thread is alive; a
  connected client with no poller now answers `degraded` instead of a healthy
  200, because every page still renders and none of them will refresh again.
- **Shell completion.** `recoverage --install-completion` installs completion
  for bash, zsh, fish or PowerShell, and `--show-completion` prints the script
  for a shell the installer does not cover. Command and flag names now
  complete; they did not before.
- **`recoverage config` prints the configuration `serve` would start with.**
  Same merge, same validation, no listener bound, so a deployment can confirm
  its environment (or diff two of them) before anything listens. `--json`
  emits the same object for a script. The token is reported as `set`/`unset`,
  and the CORS allowlist is reported as installed (default port dropped, host
  lowercased) rather than as typed, so the checked value is the value the
  server matches against.
- **Every command validates the `RECOVERAGE_*` environment, not just
  `serve`.** `stats`, `export`, `check`, `open` and `regen` read it too, and a
  misspelled variable there was a silent no-op: the command ran with a
  default the operator did not ask for. They now exit 2 with the variable
  named, the same contract `serve` already had, and an empty `RECOVERAGE_DB`
  is a one-line error instead of a traceback.
- **Every response carries a request id, and the log repeats it.** The server
  logged the method and path on the way in but never the status, the duration,
  or which client asked, so a report of "the export was slow" could not be
  matched to anything in the log. Each response now carries `X-Request-ID`
  (minted per request, or taken from the caller's own `X-Request-ID` when one
  is sent), and every log line for the request repeats it as `[rid=...]`,
  including the traceback of an unhandled error. `--log-level DEBUG` gives one
  line per request with its status and duration; a request over a second is
  one `WARNING` line at any level. The per-request line that used to be
  emitted on the way in is not repeated on the way out.
- **`/api/health` reports the request counters for the process.** `total`,
  `errors` (5xx), `slow`, `in_flight`, the latency extremes, and a breakdown
  by status class and by route rule, so the error rate and the slowest
  endpoint are readable without attaching a debugger. Routes are counted by
  their rule rather than the raw path, keeping the breakdown bounded.
- **`GET /api/targets/<target>/stats` revalidates.** It was the only
  DB-derived read endpoint with no validator: every other one (`/data`, `/asm`,
  `/sections/<section>/bytes`, `/potato`) sends an `ETag` over the WAL-aware
  freshness stamp of `coverage.db` plus the request's own identity, and answers
  `If-None-Match` with a 304. `/stats` sent `Cache-Control: no-store` and
  re-ran its full-cells-table aggregation on every poll. It now sends the same
  `ETag` and `Cache-Control: no-cache, must-revalidate`, so a polling consumer
  gets an empty 304 while the database is unchanged.
- **`POST /api/targets/<target>/functions` checks the request's media type.**
  A `Content-Type` of `application/json` or any `application/*+json` is
  accepted; a declared non-JSON type is a `415` naming the type and the one
  expected, instead of a body that happened to parse and a `400` that read as
  "your JSON is broken" when the bytes were fine. Omitting the header is still
  accepted, so a header-less client keeps working (`curl -d` needs
  `-H 'Content-Type: application/json'`). The error `code` is the new
  `unsupported_media_type`; `415` had no entry in the status-to-code map and
  would have been labelled `internal`.
- **`recoverage serve` reads its configuration from the environment.**
  `RECOVERAGE_PORT`, `RECOVERAGE_BIND`, `RECOVERAGE_ALLOW_REMOTE`,
  `RECOVERAGE_CORS`, `RECOVERAGE_CORS_ORIGIN`, `RECOVERAGE_TOKEN` and
  `RECOVERAGE_DB` supply the default for the matching flag; the flag still
  wins. `RECOVERAGE_TOKEN` keeps the bearer token out of the process listing
  that `--token` exposes it to, and `RECOVERAGE_DB` serves a
  `coverage.db` the process was not started from the root of. Values are
  validated at startup: a bad port, boolean or empty value, and a misspelled
  `RECOVERAGE_*` name, each exit 2 naming the variable. The resolved settings
  are printed on startup, the token as `token=set`.
- **`POST /api/regen` accepts an `Idempotency-Key` header.** A regen is a
  convergent rebuild, so a duplicate ends in the same state as the first run,
  but a client retrying the request it never saw answered (a replayed proxy
  hop, a lost response, a double-clicked Reload) paid for a second full
  catalog + build-db. Send a key: once the run completes the server remembers
  it and answers a later request carrying it with `{"ok": true}` and
  `Idempotent-Replay: true` without regenerating. A failed run is not
  remembered, so retrying a failure retries for real. The Reload button sends
  a fresh key per click. Keys are held for 10 minutes, 128 at a time, and a key
  outside 1-128 characters of `[A-Za-z0-9._:-]` is a 400.
- **`--log-level` and `RECOVERAGE_LOG_LEVEL` set the server's log threshold.**
  Previously the level was hardcoded to `INFO`, so a deployment could not turn
  the per-request chatter down or the detail up without a code change. Accepts
  a `logging` level name, case-insensitively, or its number; an unknown name
  exits 2 naming the variable instead of silently leaving the logger at
  `WARNING`. The resolved level is printed with the other startup settings.
- **`recoverage open` reads `RECOVERAGE_PORT`.** It defaulted to `8001` while
  `serve` read the environment, so a deployment off the default port had to be
  repeated in every `open` invocation. The flag still wins.
- **The distribution ships a `NOTICE`.** The wheel bundles the vendored
  VanJS and Highlight.js assets, whose grants travelled only in the GitHub
  README, so an installed copy carried the MIT license and no way back to
  either. `NOTICE` names each bundled blob with its source and license, and is
  listed in `license-files` so it ships alongside `LICENSE`.

### Breaking

- **`server.resolve_targets` returns the one ordered target list, not a
  `(target_ids, targets)` pair.** Before: a two-element tuple whose first
  element was raw DB order and whose second was config-declared first. After:
  the second element alone, so `target_ids, targets = resolve_targets(c)`
  raises `ValueError: not enough values to unpack`. Drop the unpacking and use
  the returned list. Every in-tree caller already discarded the first
  element, which is what left a second ordering alive for the SPA and Potato
  Mode to agree not to use.
- **`recoverage check --min-coverage` out of range exits 2, not 1.** A
  threshold outside 0-100 is a usage error, and a non-numeric value already
  exited 2 from the parser; the range check exited 1, the same code as a
  genuine coverage failure, so a CI job could not tell a mistyped flag from a
  build that dropped below the gate. The `--json` error object reports
  `"exit_code": 2` with it. A gate failure still exits 1.
- **A CORS origin no browser could send is refused at startup, not dropped
  with a warning.** `--cors-origin http://user@host.test` (or the same entry
  in `RECOVERAGE_CORS_ORIGIN`) used to print a warning and start with an
  allowlist one entry short of what was written, so the server refused
  exactly the cross-origin reads that entry was there to allow and the only
  clue was a browser console. It now exits 2 with the offending origin named,
  for the flag and the variable alike. An origin is still only checked while
  CORS is on, because that is the only case where it would have been
  installed; a normalizable origin is stored normalized, as before.
- **`RECOVERAGE_CORS_ORIGIN` set to an empty value is a startup error.** A
  unit file, a container environment and a CI job all spell "not configured"
  as an empty value, and it used to start a server with CORS on and an
  allowlist of nothing. Unset it instead. Every other `RECOVERAGE_*` string
  setting already drew this line.

### Changed

- **The dashboard dropped its frosted surfaces.** The topbar and the loading
  overlay are opaque now, with no `backdrop-filter`: over the near-black
  ground the blur showed nothing, and both sit over content that repaints
  (the whole map), so the blur cost a re-filter per frame. The loading
  overlay's pulse was always the signal, not the glass. The modal scrim keeps
  its blur, which is the one place the effect carries an affordance.

- **The code theme follows the app palette.** `assets/hljs.css` reads
  `--text`, `--muted`, `--link` and the status text tokens from `style.css`
  instead of restating their hexes, so a palette change reaches the code pane
  rather than leaving it on last release's hue. The four values that stay
  literals are lightened steps of a status hue, which a status hue tuned as a
  cell fill cannot be.

- **`?status=` on the paginated function list rejects a status rebrew does not
  define.** `GET /api/targets/<target>/functions?status=` answers `400` naming
  the accepted values for anything outside rebrew's status vocabulary, where it
  used to answer `200` with an empty page. A filter that can match no row and a
  typo were indistinguishable, and a client filtering on `EXACT` against a
  target that has none had no way to tell the two apart. Every status the
  database can hold is still accepted, and the accepted set is read from rebrew
  rather than restated, so a status rebrew adds is filterable as soon as it
  lands.
- **A stale `uv.lock` now fails the run instead of installing anyway.** Every
  `uv sync` and `uv run` in the Makefile, in `package.json` and in CI moved
  from `--frozen` to `--locked`. Both refuse to rewrite the lockfile, but
  `--frozen` installs it even when `pyproject.toml` no longer matches, so a
  dependency edit that skipped `uv lock` passed CI while testing the previous
  tree. Run `uv lock` after changing a dependency, and bump
  `REBREW_REF`/`REBREW_SHA` in `tools/ci_clone_rebrew.sh` if rebrew moved. The
  `sbom` job keeps `--frozen`: it is the one job with no sibling `../rebrew` to
  resolve the path dependency against.
- **The rebrew tag, commit and clone URL are written in one file.** The
  composite action's `clone-url` input had a URL default duplicating
  `tools/ci_clone_rebrew.sh`, and `README.md`, `CONTRIBUTING.md` and
  `AGENTS.md` each restated the pinned tag and commit in prose. The input stays
  for a fork or a mirror, with an empty default; the documents now name the
  script that holds the pin. `CONTRIBUTING.md` no longer tells a contributor to
  reassemble the clone by hand, which is how the uncommitted-work guard and the
  tag-moved check get skipped.
- **The SBOM upload fails when the export is missing or empty.**
  `upload-artifact` defaults to warning and would have left a green job with no
  inventory attached.
- **Potato Mode's detail panel resolves a cell's parent without walking the
  section.** Opening a block whose cell names a parent function searched every
  cell of the section for that name on each request, which on a large `.text`
  cost more than the render that asked for it (4.7 ms against a ~4 ms page on
  40k cells). The name-to-cell index is now derived once per decoded section,
  under the same snapshot key as the grid it reads, and rebuilt only when
  coverage.db changes. Blocks without a parent never build it.
- **The dashboard loads measurably less on every visit.** The inlined shell
  and the packaged assets are now served as the *smallest* representation the
  browser accepts, rather than under a fixed `zstd`-first preference, and both
  compress at maximum effort instead of the per-request settings. The shell
  drops from 17,568 to 14,537 bytes, which puts it back inside the initial
  congestion window (14,600) and saves a second round trip before the first
  paint on any zstd-capable browser (and to 14,090 once the metadata grid below
  moved out of it); `hljs.min.js` drops 45,575 to 37,714 and
  `detail.js` 10,468 to 8,583. The shell also gained a strong `ETag` and
  answers `If-None-Match` with a 304, so a repeat visit re-downloads none of
  it: it was the one response still served `no-store`, so every reload pulled
  the full document while the assets beneath it revalidated to nothing.
- **The selected function's metadata grid moved into `detail.js`.** The grid
  under the panel title renders nothing at first paint (no function is
  selected then), so the shell was downloading and parsing it to draw an
  empty panel. `detail.js` already owns the rest of that pane and is preloaded
  alongside it. The shell is now 14,090 brotli bytes, 510 under the congestion
  window; `detail.js` is 10,186.
  Dynamic API responses are unchanged: they keep the fixed preference order and
  the cheap settings, because there the extra compression passes are paid per
  request.
- **`make shell-lint` and `make yaml-lint` check the tree's non-Python
  sources.** The `tools/*.sh` scripts ran under `bash` with no shellcheck and
  the `.github/` definitions were read by no linter at all; both now run in
  the `lint` CI job, alongside the ruff targets in `make all`. The yamllint
  settings live in `.yamllint.yaml`. ruff additionally selects the `PTH`
  and `RUF` groups, both clean on this tree.
- **The `/potato` route lives in `recoverage.potato`, next to the renderer it
  serves.** `ui.handle_potato` imported the renderer inside the handler body
  and reached back for a private helper; the route now sits with
  `render_potato` and `webapp` imports `potato` alongside `api` and `ui`.
  Same responses, same headers, same 503 and 500 bodies.
- **`_db_path` is imported from `recoverage._paths`, not re-exported through
  `recoverage.server`.** `api`, `potato` and `cli` now name the same module as
  the helper's owner.

- **One mechanism pins the sibling `rebrew` checkout.** Every CI job ran the
  `sibling-rebrew` composite action and then `tools/ci_clone_rebrew.sh`, which
  deletes the clone the action made and fetches the tag again. The action
  carried its own ref, a moving `main` commit that no check compared against
  the tag-and-SHA pair the script verifies. The action is gone; the script is
  the single pin, and `tests/test_supply_chain.py` fails if a second mechanism
  comes back or if the `Makefile` pin drifts from the script.

- **`tools/oxlint/rikalabs-strict.json` records where it came from.** The
  checked-in copy of the Rika-Labs `strict` preset carried no license, so the
  README now names the package version and its MIT license, and
  `tools/flatten_rikalabs_strict.py` refuses to regenerate the preset if a
  bump changes that license.

- **The design docs describe the code as it is.** `USER_STORIES.md` and
  `DESIGN.md` still described a DOM grid of per-cell nodes, CSS-class
  filtering, a bare `recoverage` command that serves on its own, and an
  inlined shell of 14.55 KB; the SPA paints one canvas per section, filters
  with a second alpha pass over cached rects, is launched as
  `recoverage serve`, and the shell compresses to 14.1 KB. The cell-state
  colour list, Potato Mode's colour table, the Potato test counts and the
  payload budget now match the code, and a test fails when a cell state
  drops out of the documented table.
- **Static assets revalidate instead of re-downloading.** The ten
  compressed assets sent `Cache-Control: no-cache` with no validator, so a
  repeat visit re-sent 55 KB and every asm-pane opening re-sent
  `hljs.min.js` and its grammars. Each now carries a strong ETag (per
  content-encoding, so a brotli and a zstd body never share one) and answers
  304 to a matching `If-None-Match`. `max-age` stays at 0 on purpose: the URLs
  are not content-hashed, so an upgrade changes the bytes under the same name.
- **Syntax highlighting follows the documented palette.** Every highlight.js
  token color in both themes was a hand-picked literal outside the palette and
  now derives from it, so the code and hex panes restyle with the theme
  instead of drifting from it.
- **Badge, link, and progress-track colors derive from the palette** rather
  than repeating hex literals, including the empty progress-bar track, which
  is `--none` composited over the panel color.
- **The function list's row total is memoized, and the disassembly memo is
  bounded.** The paginated list ran `COUNT(*)` over `functions` on every
  filter, status and page change (7.2 ms unfiltered on a 20k-function
  target), for a number the database had not changed; it is now keyed by the
  same WAL-aware snapshot the other memos use plus the exact filter triple, so
  a rebuild or a different filter misses. The disassembly memo was sized at
  2048 entries against a worst case of ~72 KB of rendered text per entry
  (4096 bytes of x86, the `?size=` clamp the SPA sends), so it could retain
  ~148 MB for a cache whose hits are rare: the ETag answers the browser's
  repeat clicks with a 304 first. It is capped at 128 entries, near 9 MB.
- **The dashboard's corners and headings match its own logo.** Border radii
  came from nine different values, none of them a token, so the panels and
  grids read as rounded web cards over a phosphor grid. Three steps now
  (`--radius-hair`, `--radius`, `--radius-pill`) at terminal scale, and the
  wordmark, section titles and panel titles wear the monospace face the
  favicon already ships, so the product is recognizable with the logo
  removed. The soft drop shadow under the map and panel is gone; the
  border does that work.

### Fixed

- **`/api/targets/<target>/data` lost per-section stats to a partial cache.**
  The endpoint read the materialized `section_cell_stats` table with a query
  of its own instead of the shared reader every other surface uses, so a cache
  covering only some of a target's sections served buckets for those and none
  for the rest, and a database predating the table failed with `no such table`
  where `/api/targets/<target>/stats` still answered. Both now fall back to the
  live `cells` aggregation, as `/stats` and Potato Mode already did.
- **Numbers in a query string were read in whatever digits the operator's
  locale used.** `?size=٤٠٩٦` served a 4096-byte slice, `?page=1_0` opened
  page 10, and a batch VA list accepted `"١٠"` as address 16, because `int()`
  takes digits from the whole Unicode Nd/Nl/No sets and the `_` separator.
  Every integer a request supplies now goes through one ASCII-only parse
  (`?size=`, `?offset=`, `?limit=`, the batch VA list, and Potato Mode's
  `?page=` and `?idx=`), matching the rule every `RECOVERAGE_*` integer
  already followed; anything else is the 400 or the default it always was.
- **Potato Mode could cache a grid from before a rebuild under the fingerprint
  that superseded it.** The grid and per-section-stats memos took their change
  token from inside the render's pinned read snapshot, so a `rebrew build-db`
  committing midway was read as the new fingerprint on both sides of the
  publish check, matched, and filed the previous build's cells where every
  later request looked for the new ones. The grid then showed pre-rebuild
  coverage with no rebuild left to invalidate it. The render now takes its
  token before the connection opens, as the API surfaces already did.
- **`POST /api/regen` no longer 500s on a non-UTF-8 `Idempotency-Key`.** Every
  other request header goes through the guarded reader, which answers absent
  for a value the WSGI layer cannot decode; this one read the environ entry
  directly, so a client sending a latin-1 byte in the header got a traceback in
  the log and an HTML 500 instead of the documented 400.
- **Potato Mode's function list renders an empty Size cell for a row with no
  size** instead of the literal text `None`; the Module column beside it
  already did.
- **The type gate is green.** `make type-check` failed on the tree it was
  introduced with: the serving stack's handler and server classes read four
  attributes wsgiref assigns without declaring them, and the vendored-plugin
  manifest tool read a count out of a `dict[str, object]`. Both now name what
  they rely on.
- **A Potato Mode filter pill reported the wrong state.** Each pill's row
  identity was its accesskey letter rather than the filter key, so the
  "every filter key has a pill" and "a pill toggles only its own filter"
  checks could not pass and no caller could tell the two apart. The pill
  renders and links exactly as before.
- **An IPv6 `--bind` could never listen.** `RECOVERAGE_BIND` and `--bind`
  deliberately keep the colons of an IPv6 address, but the listener inherited
  wsgiref's `AF_INET` and failed in `socket.bind()` on every platform, then
  reported "is another instance already running?" for what was an
  address-family mismatch. The server now opens an IPv6 socket when the bind
  address resolves to IPv6, so `recoverage serve --bind ::1` and `--bind ::`
  work.
- **The inlined SPA shell had outgrown the initial congestion window.** The
  three code sections and their hexagon logo, whose Copy/Open controls cannot
  paint before `detail.js` loads, had stayed in `app.js`, so the shell measured
  14,652 B brotli against the 14,600 B window: a second round trip before the
  first paint, on every visit, and one a startup log line said nothing about.
  They moved to `detail.js` alongside the grid and the hex dump, where the rest
  of the deferred work already lived, bringing the shell back to 14,075 B. The
  suite now fails on a shell that crosses the window, so it is a gate and not
  only a warning.
- **A dead database watcher is now visible in the server log.** The poller's
  first snapshot ran outside the guard that protects each poll, so a
  `coverage.db` that could not be stat'ed killed the thread with its traceback
  going to a stream nobody reads. Live reload was then off for the rest of the
  process, and `/api/health` still answered `healthy` whenever no
  event-stream client was connected. The whole loop is guarded now, and an
  escape names the condition and says live reload needs a restart.
- **`/api/health` logs a state change, not one line per probe.** The endpoint
  logged a warning on every check while the database was unreadable, so a
  monitor pointed at it filled the log with the same line and the operator
  learned to skip it. The entry into the state and the recovery are the two
  lines that carry news; every reason a probe found is named in the first one,
  and repeats stay silent.
- **Potato Mode's filter pills report their filter key again.** A pill row
  carried the filter's display letter in the slot that names which filter it
  toggles, so nothing could tell an `exact` pill from a `stub` one by key.
  The lowercase accesskey that occupied the same tuple was never read by
  anything and is gone.
- **A bind address nothing could resolve started the server anyway.**
  `RECOVERAGE_BIND` rejected an empty value but nothing else, so a trailing
  space from a unit-file quoting slip, an embedded control character, or a
  `host:port` spelling passed validation and printed in the startup banner.
  The failure arrived from the resolver inside the listener, after the DB
  watcher, the cache warmup and the browser opener had started, as an
  "is another instance already running?" message. Both sources are validated
  at startup now and exit 2 with the variable named.
- **An unreadable database answered with a plausible payload.** Every
  derived-table fallback (`section_cell_stats`, `section_cells_json`, the
  optional v6 columns) caught the whole `sqlite3.Error` to degrade on a
  database that predates them, which quietly widened "this table is absent" to
  "this database cannot be read". A locked or truncated `coverage.db`
  therefore produced a correct-looking cells-derived `/stats`, `/data` or
  Potato map header, with no log line and nothing in the response saying the
  read had failed. The fallbacks now apply only to a genuinely missing schema
  object; anything else reaches the 503 `db_unavailable` contract those
  surfaces already give the same database, and a function panel renders
  without its verification rows only when there is genuinely no verify record.
- **A broken request body was reported as malformed JSON.** `POST
  /api/targets/<target>/functions` turned a failed body read into an empty
  body, so a client whose connection dropped mid-transfer was told "Body must
  be a JSON object" and pointed at its own payload for a fault it could not
  see. A read that fails is now named as one, and logged.
- **A rejected auth cookie was silent.** If the `Set-Cookie` for a share link
  was refused, the reader was authenticated for exactly one request and 401'd
  on every link after it, which reads as a broken server. The page still
  renders; the log now says what happened.
- **`/api/targets` and Potato Mode's open failure logged no cause.** Both
  reported "database unavailable" with the path alone, so a missing, locked
  and corrupt database were indistinguishable without reading the source. Both
  now log the exception class and message, as the API's 503 path already did.
- **A partially populated cache dropped whole sections.** The dashboard
  prefers `section_cell_stats` and `section_cells_json` over re-deriving them
  from `cells`, and it decided which to use by asking whether they exist. A
  database carrying a current-codec cache that covers only some of a target's
  sections passed that check, so the sections it omitted were never read from
  anywhere: they reported no coverage in `/stats` or the Potato map header, and
  their grid rendered as a section of entirely `none` bytes. Every read now
  takes the union of the cache and the sections it should have covered, filling
  only the gap and only from `cells`.
- **Potato Mode lost the `--token` credential on the first click.** The
  share link (`?token=`) set the browser cookie on `/` only, and every link
  Potato Mode renders is relative, so a reader who arrived at
  `/potato?token=...` got the page once and the 401 page on every link
  afterwards. Both page routes now set the cookie, from one shared helper.
- **A byte count was read with the wrong base.** `?size=` and `?offset=` went
  through `int(value, 0)`, which rejects a zero-padded decimal (`size=064`)
  and accepts the `0b`/`0o` spellings these endpoints never documented. Both
  now take a decimal count or a `0x`-prefixed hex one, as the query-parameter
  rules say.
- **`/asm` reported a missing original binary as a 422 in its text form.**
  The text representation and `format=json` disagreed for the same request:
  against a target with no binary configured, `format=json` answered 404
  `DLL not found` (as `/sections/<section>/bytes` does) and the default text
  form answered 422 "not enough bytes in DLL". That reads as an address past
  the end of the section and sends the caller looking in the wrong place. The
  binary is now resolved once, before the format branch, so both forms answer
  the same 404 with the `[targets.<id>].binary` hint, and the 422 is left to
  mean what it says: the window really did run past the loaded binary's end.
- **A refused `/src/` or `/original/` path answered a bare word under
  `text/html`, with no `Cache-Control`.** The traversal and NUL refusals wrote
  `b"forbidden"` / `b"not found"` directly, so a shared cache was free to store
  and replay the refusal, and a client parsing the server's error contract had
  a second format to special-case. Both now answer the same
  `{"error", "code", "detail"}` envelope every other failure uses, with
  `Cache-Control: no-store`.
- **The DB freshness stamp could report a rebuild before it happened.** The
  stamp is the database file's mtime, converted with `mtime_ns / 1e9`, and a
  float second cannot hold a nanosecond: the conversion rounded to the nearest
  whole second, so a file written at `12:34:59.999999999` was reported as
  `12:35:00`, and Potato Mode's `HH:MM` footer carried that into the displayed
  minute. Both surfaces now convert with integer arithmetic, which truncates,
  the only direction a freshness stamp may err in. `/api/health`'s `mtime` and
  `mtime_utc` also come off that one conversion, so the two fields in the same
  object can no longer disagree by a rounding step.
- **Log lines carried a time of day and nothing else.** `23:59` and `00:01`
  read alike, and a log spanning a fall-back transition printed its repeated
  hour twice with nothing to tell the two apart. The stamp is now
  `YYYY-MM-DD HH:MM:SS+ZZZZ`, so a line can be placed on a timeline and the
  local zone is on the line rather than assumed.
- **A drive-relative `files[0]` read the wrong file on Windows.** Potato
  Mode's C-source loader rejected absolute paths and `..`, but a
  drive-relative name (`C:foo.c`) is neither, and joining it onto the
  source root resolved it against the drive's own working directory. The
  guard now keys on the path's `anchor`, which covers the drive, the
  leading separator, and a UNC share alike.
- **`/api/health`'s `mean_ms` averaged in the requests it excludes.**
  `/api/events` holds its response open by design, so its "duration" is
  connection lifetime; it is already kept out of `max_ms` and the slow count.
  The mean divided by every finished request anyway, so a browser tab left on
  the dashboard for an hour dragged the reported average down to a fraction of
  the real service time. It now averages the timed requests only.
- **A function the search box finds can be opened by name.** The name form of
  `GET /api/targets/<target>/functions/<va>` compared the symbol byte for byte,
  so a name spelled the way the user has it failed: the NFD spelling a macOS
  clipboard hands over (`e` + U+0301 against the stored `é`), a different case,
  or the ASCII spelling of a name whose `ß` casefolds to `ss`. The row the
  search highlighted 404'd on open. The lookup now compares through the same
  NFC + case fold every search uses, so all three resolve, and the stored name
  is still what comes back.
- **A crafted request could add a line to the log without a newline.** The
  escaping of control characters in request-derived log fields covered C0 and
  DEL but not the C1 controls or U+2028/U+2029, which a header value carries
  literally. A `X-Request-ID` ending in U+2028 followed by a forged line read
  as two log entries in most viewers.
- **A non-ASCII request no longer costs the log line under `LC_ALL=C`.** The
  log stream carried the locale's codec, so a CJK target id or an accented
  symbol name turned the record into a `--- Logging error ---` traceback that
  said nothing about the request. Unencodable characters are now written as
  escapes, the same treatment stdout already had.
- **A `db/coverage.db` left by an older checkout no longer fails the suite.**
  The synthetic database the DB-gated tests read is gitignored, so a copy
  written before a schema change survived with the old column units (a
  `verify_results.similarity` on the 0-100 scale) and the tests then asserted
  against data this tree no longer produces, while CI, which never has the
  file, stayed green. Outside a real rebrew project the file is now rebuilt
  every session.
- **A `Host` or `Origin` header carrying whitespace or a C1 control byte was
  parsed as a hostname.** The parser behind the DNS-rebinding allowlist, the
  CORS allowlist and the localhost-only guard on `POST /api/regen` rejected
  userinfo, escapes and C0 control bytes, but let a space, a tab or U+0080
  through to `urlsplit`, which carries it into the hostname. Such a value is
  not one a browser sends, and the normalized form could be stored in the
  allowlist and echoed back as `Access-Control-Allow-Origin`. The whole
  control range (C0, DEL, C1) and whitespace are refused now.
- **A `RECOVERAGE_PORT` in non-ASCII digits bound a port instead of
  reporting the mistake.** `int()` reads every Unicode decimal digit, so a
  fullwidth or Arabic-Indic port resolved to the number it looked like, and
  `1_0` was accepted too. The readers now require an ASCII decimal run, which
  is what the error message always claimed to want.
- **`RECOVERAGE_LOG_LEVEL` could raise a bare `ValueError` instead of a
  `ConfigError`.** A number longer than CPython's conversion limit fails the
  conversion, not the parse, so it escaped as a traceback out of every
  command. It is a bad value now, reported as one.
- **`RECOVERAGE_CORS_ORIGIN` stored an origin no browser can send.** An item
  carrying a control character can never match a request `Origin`, so `--cors`
  came up with an allowlist one entry short of what was written, silently. It
  is a startup error now.
- **The verified code-similarity reads 100x low.** `verify_results.similarity`
  is stored as a 0-1 fraction (the column CHECKs the unit interval, and
  rebrew's verify import divides its percent scale by 100), but the SPA and
  Potato Mode printed it unscaled: an 87.3% match showed as `0.9%`. Both now
  scale by 100, like the `functions.similarity` field beside it.
- **A section at file offset 0 lost its Original Bytes.** Potato Mode treated
  a `fileOffset` of 0 as "not file-backed" and dropped the byte dump and data
  inspector for every cell in such a section, while `/api/.../bytes` serves
  the same section happily. Only a NULL `fileOffset` means unbacked now.
- **`--no-color`, `NO_COLOR` and `TERM=dumb` silence every colored path.** The
  exit-2 configuration errors (a bad `--port`, a bad `RECOVERAGE_*` value) went
  out through `typer.secho` instead of the `_secho` wrapper that applies the
  opt-outs, so a red escape was written into a log that had asked for no color.
  The `stats` table is the other half: Rich detects `NO_COLOR` and
  `TERM=dumb` itself but cannot see the `--no-color` flag, so the flag now
  reaches its `Console` as well.
- **The supply-chain pin test reads the mechanism CI actually uses.** CI
  fetches the sibling rebrew through the `sibling-rebrew` composite action,
  which is the one place a job may run `tools/ci_clone_rebrew.sh`. The test
  still looked for the script path in each job body and asserted that no local
  action existed, so it failed on the correct CI configuration. It now checks
  that every installing job uses the action, that the action runs the pinned
  script, and that neither the job nor the action carries a pin of its own.
- **`--json` reports every failure in the same envelope.** `check --json`
  already answered a failed gate, a bad `--min-coverage` and an empty result
  set with `{"error": ..., "exit_code": N}` on stdout, but a missing or
  unreadable database and an unknown `--target` still printed a plain stderr
  line, leaving `recoverage check --json | jq` to fail on empty input.
  `stats --json` and `export --format json` had no envelope at all. Every
  failure in a machine-readable mode now answers the same shape on stdout;
  the human form is unchanged.
- **`recoverage stats` no longer starts its output with a blank line.** The
  first target's heading carried a leading newline that no later heading did,
  so redirected output opened with an empty line, the rule `export --format
  md` already followed.
- **`recoverage serve --help` and `recoverage open --help` no longer show raw
  reStructuredText markup.** Their descriptions wrapped flag and command names
  in double backticks, which Rich rendered literally.
- **The per-section buckets reconcile again, and `/stats` agrees with `/data`.**
  `/api/targets/<t>/stats` overwrote the materialized `exact_count` with a
  `cells`-side count of `exact` alone, while `rebrew build-db`, `/data`, Potato
  Mode and the grid palette all fold `verified` in (it is a match, and its
  bytes were already counted as covered). A database holding `VERIFIED` cells
  therefore reported a `total_cells` its buckets could not sum to, and the same
  database answered two different stats depending on whether `build-db` had
  run. The endpoint now reads rebrew's bucket definitions instead of
  restating one of them, and the live-query fallback (a database predating the
  materialized table) computes the same ones, so both paths return the same
  numbers and `total_cells` equals the sum of the buckets.
- **A failed request stays counted on its route in `/api/health`.** A request
  that failed after `after_request` had filed it as a 200 is re-bucketed into
  its real status class, but the per-route row retracted it instead of moving
  it: a route whose every request failed reported `requests: 0, errors: 3`,
  and the per-route request counts no longer summed to `total`. The route's
  error count now also follows the same 500 threshold as the process-wide one.
- **`/src/<path>` and `/original/<path>` answer 404 instead of 500 for a path
  holding a NUL.** `os.realpath` raises `ValueError` on an embedded NUL, and
  the containment check resolves the candidate before serving it, so
  `GET /src/%00` raised out of the route and returned bottle's 500 page with a
  traceback. No filename holds a NUL, so the request is now refused before the
  filesystem is touched.
- **`/api/health` reports a rebuild that committed only to the WAL.** Its
  `db.mtime` was the main file's `st_mtime`, the one remaining raw-mtime read
  in a freshness field: `coverage.db` runs in WAL mode, so a `rebrew build-db`
  that commits without checkpointing leaves that value where it was, and
  health reported a rebuild that had already happened as not yet done. It now
  reads the newest stamp across `coverage.db` and its `-wal` sibling, the same
  contract the ETags, the memos, the SSE watcher and the Potato Mode footer
  already use, and adds `db.mtime_utc`: the same instant as ISO-8601 with an
  explicit `+00:00`, so a client no longer has to assume the server's zone.
- **The event-stream 503 states one retry time, not two.** Its body said to
  retry after the poll interval while the `Retry-After` header said the
  heartbeat interval, so a client reading the header waited three times as long
  as one reading the body. Both now send the poll interval.
- **`make test` and the other `uv run` targets work on a clean clone without
  `make setup` first.** They now pass `--extra dev` the way `make setup` does,
  so a contributor who runs the loop before the bootstrap gets the tests
  instead of `No module named pytest`.
- **CI installs rebrew one way again.** Every installing job referenced
  `.github/actions/sibling-rebrew` while the file did not exist, so each job
  would have stopped at that step; the action is back, it takes the clone URL
  and never the tag or commit, and the four inline copies of the clone step,
  the second mechanism the pin test rejects, are gone. The pin lives in
  `tools/ci_clone_rebrew.sh` and the action is its only caller.
- **The payload-memo concurrency tests install the request stand-in where
  `api._query_param` reads it**, so a `?section=` filter is no longer dropped
  and the follower's memo key matches the one under test.
- **Search finds a name whatever its accents and spelling.** The search box
  (Potato Mode and the SPA) matched through SQL `LIKE`, which folds case for
  ASCII only, so `CAFÉ` returned nothing for `Café_Render` and the NFD spelling
  a macOS-side tool writes never matched its NFC twin. A term carrying a
  non-ASCII character now also compares NFC + case-folded, and a function with
  no `symbol` is no longer invisible to every search (a NULL in the `OR` chain
  made the whole predicate NULL, so `AND` dropped the row).
- **A request header carrying a non-UTF-8 byte no longer answers 500.** A WSGI
  server hands header bytes over as latin-1, so a peer can send a byte above
  `0x7f`; reading it raised `UnicodeDecodeError`, which turned one junk header
  into a 500 plus a traceback in the log, on any route. Every header read now
  goes through `server._header`, and a value that is not decodable text reads
  as absent, which is what the field-value grammar already implies.
- **The `.text` progress bar no longer mixes two denominators.** Its Exact,
  Reloc, Near-match and Stub segments are shares of `totalFunctions` (the
  `matched` stat beside them is a function count), but Padding was added as
  `paddingBytes / section size`, so a section with 900 of 1000 functions
  matched and a 20 KB padding run in 100 KB summed to 110%. The remainder
  clamped to zero, painting the 100 unmatched functions no grey at all, and
  Potato Mode's bar drew the trailing bands past the end of its track, where
  the rounded-corner clip cut them off. Every segment of a bar now shares one
  denominator, and Padding (a cell state with no function counterpart) is a
  segment only on the byte-counted bars. Potato Mode's bar additionally clamps
  to its own track, so no segment list can draw past it.
- **A grid cell wider than one row no longer overruns it in the SPA.** The hit
  map wrote the run's columns from the cell's position, spilling into the next
  row (where the typed array dropped them, leaving the tail unpaintable and
  unclickable), and a run of 65536 stored as 0 in the `Uint16Array` span column
  drew a negative-width rect. A run is now capped to the column count, which
  is all a single row can show, and floors at one column.
- **The SPA grid is re-laid out when a rebuild re-spans a section.** Layout
  was memoized on `(column count, cell count)`, and a rebuild that moved a
  cell's start without changing how many there are left the key matching: the
  stale hit-map and rect geometry mis-painted the section and handed a click
  the wrong cell. The memo now keys on the packed cell object itself, which
  `packSection` returns fresh per section version and after a lazy cells
  fetch, so identity is exactly "the cells changed". A section that declares
  a different column count after a rebuild also re-wraps, which a
  `getComputedStyle` read of the old width could not catch.
- **The function list's `total` and its page come from one version of the
  database.** The endpoint runs the `COUNT(*)` and the page `SELECT` as two
  separate statements, and Python's sqlite3 opens a deferred transaction per
  statement, so a `rebrew build-db` committing between them answered with one
  build's row count beside the next build's rows: the SPA then paginated
  against a total the rows did not match. Both now run inside a pinned
  snapshot, the same read the `/data` and `/stats` endpoints use.
- **Clicking a cell no longer lets a slower earlier selection win.** Selecting
  a cell with no function started a `/asm` request that was never tied to the
  selection, so a response landing after the user had already clicked
  elsewhere overwrote the assembly pane with the previous block's
  disassembly. Every cell selection now supersedes the one before it, and the
  undocumented-block request is aborted along with the rest.
- **The first Reload click after opening the dashboard regenerates.** The
  client-side cooldown stored the previous click as `0` and compared it
  against `performance.now()`, which counts from page load: a click in the
  first five seconds of a page read as a click inside the window, so the
  regen was skipped and the UI reported the cooldown instead. The server
  had the same shape for `/api/regen`'s cooldown, which counts from boot:
  a process started seconds after a reboot rejected its first POST as rate
  limited. Both now keep "never clicked" as a distinct state.
- **Target ids, section names and file paths with a space or a non-ASCII
  character resolve again.** Bottle routes on the raw request path and
  decodes query values as latin-1, so `/api/targets/caf%C3%A9/stats` looked up
  the target `caf%C3%A9` and `?section=%C3%A9` compared against `Ã©`; every
  such target 404'd, Potato Mode's own escaped links included, and a source
  file named `naïve name.c` was unreachable. Path captures are now
  percent-decoded once as UTF-8 (`server.path_param`, applied before the
  `/src/` containment check) and query values once through
  `server.query_param`, so both halves of a request read the same text. The
  SPA encodes every DB-derived value it splices into a URL the same way.
- **`export` and `check` write UTF-8 whatever the locale says.** Both write
  target ids and section names taken from the PE image; under a non-UTF-8
  stdout codec the write raised `UnicodeEncodeError` part-way through and
  left a truncated file behind the `> coverage.csv` redirect the help text
  documents.
- **Switching to a section tab in the SPA says what is happening.** A sibling
  tab fetches its own cells on the first visit, and until they land the map
  area was an empty frame; a failed fetch left it empty for good, with nothing
  to click and nothing said. The map now shows a loading line while the cells
  are in flight and, when the fetch fails, what went wrong plus a Retry button.
- **The SPA's cell hover title says what the cell is.** It ended in a `1 fn` /
  `0 fn` flag that told the reader nothing; it now carries the state name and
  the function, in the same wording as the legend and as Potato Mode's tooltip.
- **Potato Mode's function list explains an empty result.** It printed "No
  functions found." whatever emptied it, with no sign the active search or
  status filter was the cause; it now names the query and links to the same
  list without it. The grid's search line also gained the SPA's "no matches.
  Check the spelling, or search by VA." guidance.
- **Potato Mode's Parent link opens the parent's block.** It went to a search
  for the parent instead, and the raw name went into the query string, so a
  mangled name carrying `&` or `?` split the URL. It now selects the parent's
  own block, URL-quoted, falling back to a search when the parent has no block
  in that section.
- **Functions with an unknown `markerType` are listed again.** The
  GLOBAL/DATA/VTABLE/STRING exclusion read `markerType NOT IN (...)`, and
  SQLite evaluates `NULL NOT IN (...)` to NULL, which `WHERE` rejects: on a
  `coverage.db` whose `functions.markerType` is nullable, every unmarked
  function dropped out of the SPA list, the Potato Mode function table, and
  the per-status counts. The filter is now one shared SQL fragment
  (`server.NOT_DATA_MARKER_SQL`) that keeps the NULL arm.
- **`/data` and `/stats` read one version of the database.** Both assemble
  their answer from several statements, and Python's sqlite3 opens a
  deferred transaction per statement, so a rebuild committing mid-request
  paired one build's section rows with the next build's cells. Each read now
  runs inside a pinned snapshot.
- **A Potato Mode address copied out of a table now matches in the search
  box.** The address columns print VAs zero-padded to eight digits
  (`0x00401000`) but the search predicate compared against the unpadded
  `0x401000`, so pasting a padded address found nothing. Both the Functions
  view and the grid's global dimming set match either spelling.
- **`--no-color`, `NO_COLOR`, and `TERM=dumb` are honored.** Colorized errors,
  warnings, and `check` verdicts carried ANSI escapes on a terminal even with
  `NO_COLOR` set, because click only strips escapes from a non-TTY stream. The
  global `--no-color` flag is the explicit opt-out; the environment variables
  are the convention. The opt-outs only ever force color off, so a piped run
  stays plain as before.
- **`check` keeps one report on one stream.** A section skipped for not
  existing was written to stderr while the PASS/FAIL verdicts went to stdout,
  so `check 2>/dev/null` silently dropped the sections it declined to gate.
  The skip note now follows the output mode: stdout with the other verdicts,
  stderr under `--json`, where stdout carries the payload alone.
- **`export --format md` no longer starts with a blank line.** The first
  target's heading was preceded by the separator newline that separates
  targets, so `recoverage export --format md > coverage.md` produced a file
  opening on an empty line.
- **`export --help` renders as prose.** The docstring's line-ending note was
  read as a line break by the rich help renderer, splitting the sentence
  about CSV row endings and leaving a stray quote in the help text.
- **A wrong HTTP verb on a real endpoint answers 405, not 404.** The
  path-agnostic catch-all that keeps unknown URLs from answering 405 also
  swallowed the distinction: `POST /api/health` and `GET /api/regen` both
  described resources that exist, and a client branching on 404 (stop, drop
  the resource) against 405 (try another verb) was mis-told either way. They
  now answer `405` with the `Allow` header, in the same JSON envelope as every
  other failure. A verb outside the catch-all's list is rejected before any
  handler runs and used to land on bottle's HTML error page; `/api/*` now gets
  the JSON envelope there too.
- **`?format=` on `/asm` rejects an unknown representation.** `format=jsom`
  answered 200 with the text body, so a client's typo read as a successful
  request carrying a shape it cannot parse. It is a 400 naming the accepted
  values, the value is matched case-insensitively, and an empty `format=` is
  still the default.
- **A rejected query parameter says which one and why.** The `400`s from
  `/asm` and `/sections/<section>/bytes` carried a fixed `error` string
  (`invalid va or size`, `invalid size`, `size must be positive`, `offset
  beyond section bounds`) with an empty `detail`, so a client could tell the
  request failed but not which field to fix. `detail` now carries the
  rejected value and the range it has to satisfy.
- **Coverage buckets reconcile with `total_cells`.** `/stats` and `/data`
  section objects carry an `other` bucket matching rebrew's catch-all
  (`compile_error`, `extract_error`, `invalid_va`, `missing_file`,
  `missing_size`, `skip`, `unknown`, `drift`, `unchecked`). A consumer summing
  the documented buckets now gets `total_cells` instead of a residual it read
  as zero-sized. Both query paths compute it, and a `section_cell_stats` that
  predates the column reports 0 rather than dropping the key.
- **Every cell state rebrew can write is colored.** `verified`, `drift`,
  `unchecked` and the nine problem states fell through to the `none` color and
  painted as undocumented gaps, which contradicts the number printed beside
  them: `build_db` counts `verified` as an exact match and `covered_bytes`
  covers every state that is not `none`. Both legends gained a `problem` row,
  and Potato Mode's gained a `proven` row.
- **The SPA search box reports and acts on its own state.** It gained a clear
  button, a live match count, Enter to jump to the first match, and Escape to
  clear. Clearing the state alone left the typed text in the (uncontrolled)
  input while the map stopped filtering.
- **A failed function lookup no longer leaves stale panes.** The Assembly pane
  read "Loading assembly..." forever and Copy/Open stayed enabled, so a
  lookup for a VA the database does not carry copied that literal.
- **Potato Mode hex search matches the addresses it prints.** Both the
  function-list filter and the cell dimming test built the VA string with
  `printf('0x%x', va)`, which emits no `0x` prefix, so an address copied out
  of a VA column never matched when pasted back. They now emit the same
  `0x`-prefixed spelling the column prints.
- **SSE client slots are released on every exit path.** A peer that hung up
  between the handler returning and the first write lost a slot, a file
  descriptor and a handler thread for the process's remaining lifetime,
  permanently eroding the concurrent-client cap.
- **Potato Mode never publishes a stale read into its caches.** The grid-cell
  and section-stats memos filed a payload under the new snapshot fingerprint
  even when the cursor's read snapshot predated a rebuild that a broadcast had
  already invalidated, so the stale entry survived until the next rebuild.
- **The regen cooldown notice times itself out.** "Regenerating from cache"
  and "regenerate unavailable" replaced the stats row and, unlike the loading
  state, had nothing clearing them, so a second click in quick succession
  looked like it did nothing.
- **`export --format md` emits a well-formed table.** Each section row wrote
  eleven cells (the exact/reloc/near-match triple twice) under an
  eight-column header. A test asserts every data row has the header's count.
- **`rebrew catalog --json` no longer appears in the documented pipeline.**
  That flag suppresses the data-JSON write: it only prints a summary. The
  quickstart, the pipeline diagram, the design docs, the user stories, and
  the CLI's own rebuild hint all named the summary-only form. Every one now
  shows the bare `rebrew catalog`, which is what `regen` actually runs.
- **Potato Mode responses carry a cache directive.** `/potato` was the one
  DB-derived response sent with no `Cache-Control` at all, leaving
  heuristic freshness to the browser and leaving a shared cache free to
  store and replay a page rendered for a token-bearing client. It now
  sends `no-cache, must-revalidate`, keeping the ETag's cheap 304s.
  The Potato 500 page and the HTML 401 token challenge now say `no-store`
  like every other error response.
- **Target ids are escaped in the DLL loader's warnings.** `target` is
  routable request data and originates in analyzed binary names, so a
  control character in it could forge a log line; the loader's warnings
  now route it through `_log_safe` like the rest of the request log.
- **`export --format csv` survives a non-ASCII section name.** Target and
  section names come from analyzed PE binaries, and the CSV writer wrote
  through `sys.stdout` with whatever codec the locale names, so a name with
  one accented character raised `UnicodeEncodeError` part-way through the
  export and left the redirected file truncated mid-row. The writer is now
  pinned to UTF-8, keeping the bare-`\n` line terminator contract.
- **The function source panel survives an undecodable byte.** A C source
  with a single Windows-1252 byte in a comment (0x92 is the common one)
  failed the whole UTF-8 read and the panel rendered empty. The byte now
  decodes to U+FFFD in place and the rest of the file stays readable.
- **SPA search matches non-ASCII spellings.** The grid search compared with
  `toLowerCase()`, so an NFD query from a macOS input method missed the NFC
  name in the database, and `STRASSE` never found `Straße`. Both sides are
  now composed to NFC and compared through a root-collation scan.

### Removed

- `app.js` `detailBound()` and its two spread sites: both `disabled` and
  `title` were overwritten in the same object literal, so it contributed
  nothing.
- `detail.js` `walk()`'s return value, never read; the row count is derived in
  `layout()` where the map is sized.
- `potato.py`'s `TRANSPARENT_GIF=TRANSPARENT_GIF` render kwarg: the variable
  appears in no template, so bottle discarded it.
- `server.py`'s `_STATUS_ERROR_CODES[504]`: no code path returns 504.
- The `--cell-border` custom property in both `style.css` themes: never read.

## [1.6.0] - 2026-09-27

Requires `rebrew>=2.10.0`.

### Fixed

- **Regen imports `run_catalog` from `rebrew.catalog.cli`.** Since rebrew 2.7
  the `rebrew.catalog` package does not re-export it, so `recoverage regen`,
  `serve --regen`, and `POST /api/regen` raised `ImportError` against current
  rebrew.
- **The function list skips `VTABLE` and `STRING` rows.** Potato and the
  stats query already treated those markers as data. `/api/targets/<target>/functions`
  only excluded `GLOBAL` and `DATA`, so vtable and string rows were listed
  as functions.
- **Schema v8, v9, and v10 are accepted.** Current rebrew stamps `db_version`
  `"10"`. v8 CHECK-constrains `functions.status`, v9 CHECK-constrains
  `cells.state` and adds `idx_metadata_key`, and v10 stores `extract_error`
  and `invalid_va` as cell states. None of those add or remove a column this
  server queries. The column gate applies to every known version except v3.
- **The live cell-JSON fallback uses `SECTION_CELLS_AGG_SQL`.** That is the
  ordered aggregate `build-db` writes into `section_cells_json`
  (`json_group_array` of the shared projection, `ORDER BY start`).
- **Database reads use the same read-only setup as `open_sqlite_ro` and
  hold `coverage_db_lock` shared until `close`.** `mode=ro` and `query_only`
  reject writes. `build-db --force` waits for the shared lock before
  unlinking the file.

## [1.5.0] - 2026-09-17

Requires `rebrew>=2.4.0`: the cell projection, the `cells_zstd` codec and the
v7 schema objects all ship from `rebrew.workspace`, and `server.py` imports
`CELLS_JSON_OBJECT_SQL` at module scope.

### Changed

- **Static assets are compressed and memoized.** `detail.js`, `app.js`,
  `style.css`, `print.css`, `van.min.js`, `favicon.svg` and the three
  `hljs` files were served raw by `static_file`; they now ship with the same
  content negotiation as every other response, compressed once per encoding at
  maximum brotli effort and cached for the process. `detail.js` drops from
  25 KB to 9 KB on the first-paint path and the asm-pane set from 153 KB to
  45 KB.  Requests without a supported `Accept-Encoding` still fall through to
  `static_file`, so Range and `If-Modified-Since` behave as before.
- **Cell JSON no longer carries `cells.id`.**  The served cell object lost the
  `id` key, so a consumer reading `cell["id"]` fails from this release on;
  anchor on `start`, which is stable per cell.  A removed response field is a
  major under the release policy, and this one shipped in a minor.  No consumer
  read the key, and as the
  only high-entropy column per row it was defeating compression: the 39k-cell
  `.text` payload goes from 322 KB to 74 KB on the wire (a 39k-cell section's
  full-target payload from 518 KB to 124 KB).  The projection is now the shared
  `rebrew.workspace.CELLS_JSON_OBJECT_SQL`.
- **`/data` and Potato read rebrew's materialized objects.**  The per-section
  cell JSON (`section_cells_json`, schema v7) and coverage buckets
  (`section_cell_stats`) are read directly instead of being re-derived, and the
  server falls back to the equivalent live queries when a database predates
  them, so a v6 database keeps serving.  The cache's codec is identified by its
  column name (`cells_zstd`), not by `db_version`, so a table written in an
  older codec is declined rather than mis-decoded.  Cold `/data` build:
  24.8 ms → 3.4 ms for one section and 38.9 ms → 6.8 ms for all sections, with
  payloads identical apart from the `db_version` stamp.
- **Schema v7 accepted.**  `known_schema` in the `/data` payload now advertises
  `3`–`7`, so a v7 database is not reported as an unknown schema.
- **`/stats` reads the materialized coverage buckets.**  Per-section byte
  counts come from `section_cell_stats` in one query instead of a 13-branch
  `CASE` aggregate over every cell, falling back to that aggregate for a
  database without the table.  Cold `/stats`: 17.1 ms → 7.2 ms (p95 19.0 →
  8.5 ms), field-for-field identical — `exact_count` still counts only
  `'exact'`, while the grid legend keeps folding `'verified'` into it.
- **The SPA's detail panel fills in when you select something.**  At first
  paint nothing is selected, so the three code panes used to lay out stand-in
  text and copy buttons for nobody; the panel body now holds one muted line
  until there is a selection.  The boot layout walks 147 objects instead of
  205 and the document starts 58 nodes smaller.  Selecting a block, a
  function, or a `?fn=` deep link renders the panes as before.

### Fixed

- **Potato Mode and the SPA now open the same target.** `resolve_targets`
  returns two differently-ordered lists — `target_ids` (raw DB order) and
  `targets` (config-declared first) — and Potato rendered its dropdown from the
  second while defaulting from `target_ids[0]`.  On a project whose config order
  differs from its metadata order the two surfaces disagreed, and Potato's
  selected target was not even its own dropdown's first entry.  Potato now
  defaults from the same list the SPA's `/api/targets` serves.

## [1.4.1] - 2026-09-16

### Fixed

- **SPA progress stats never clip.** The stats sit above the bar as wrapping
  plain text and the bar is a slim 14px segment strip, so every viewport —
  1440px desktop to 390px phone — shows `size · matched · coverage %` where
  the old in-bar overlay truncated mid-word.
- **SPA Copy/Open stay disabled on empty panes.** Copying `(select a
  function)` or opening a modal of it is never useful; the buttons disable
  with a "Select a block first" hint until a real selection lands (and while
  `detail.js` is still loading).
- **Canvas map no longer paints a phantom row.** Sections whose cells fill
  the last row exactly rendered one extra blank row (~250px of empty grid on
  the test DB). Row count now matches the layout walk.
- **Potato progress bar fits phones.** The fixed 700px bar overflowed narrow
  screens and clipped its stats; it is fluid-width with the stats in a cell
  below, and the map header stats wrap to their own line.
- **Potato layout stacks map over panel.** The fixed 75/25 split forced the
  page past 500px on a 390px phone, clipping both columns; stacked, each
  takes the full width (like the SPA below 1300px). Grid cells are 12px.
- **Potato detail panel drops empty rows.** NULL/empty fields (`ghidra_name
  None`, `similarity None`, …) no longer bury the populated rows; the
  duplicate `Functions for .text` caption is gone; the legend is a
  two-column nowrap lattice; section tabs lead with `.text` (PE load order).

## [1.4.0] - 2026-09-15

### Changed

- **Coverage map paints on a canvas.**  The SPA no longer builds one DOM node
  per cell (tens of thousands on a real target).  The map is packed into typed
  arrays and drawn in one pass; click, keyboard, tooltip, filters, and print
  still work.  First paint no longer waits on the original binary download.
- **`/data` skips a JSON round-trip of the cells table.**  SQLite already
  emits each section's cells as JSON; the envelope splices those arrays in
  instead of `json.loads` + `json.dumps` (~70 ms saved on an 80k-cell DB).
- **SPA first paint fetches one section.**  `GET /data?section=.text` still
  lists every section (tabs, stats) but omits sibling cell arrays; the map
  loads the rest when you switch tabs or jump to an address.
- **Potato grid merge avoids per-cell dict copies.**  One copy per merged
  output row instead of one per input cell; `?section=.text` stats query is
  filtered too (first paint `/data` 27 ms → 22 ms on a 64k-cell DB).
- **Canvas map caches layout and palette.**  Hit-map, row table, canvas size,
  and CSS palette are built once per section and reused; filter/search/focus
  repaints only redraw rects, and jump-to-cell scroll is O(1).  Repaint
  ≈ 21 ms med in Chromium on a 39k-cell map (incl. a frame wait).
- **Live reload no longer flashes the map.**  Background refresh (SSE
  `db-updated`, regen) keeps the old map visible and swaps when new data
  lands; the loading overlay and error panel are first-paint only.  Verified
  in Chromium: zero overlay flashes across a real rebuild.
- **Original binary loads on first click, not first paint.**  The multi-MB
  `/original` download moved from `loadData` to first cell selection, cutting
  first-load transfer ~3.2 MB → ~0.35 MB on a real target; the bytes pane
  shows loading state until the slice arrives.

### Fixed

- Python floor is now 3.13 (was 3.12): the required `rebrew` dependency
  raised its own floor, and fresh installs on 3.12 could no longer resolve.
  CI matrix and classifiers follow.

## [1.3.0] - 2026-09-13

### Changed

- Workspace resolution moved from the standalone `rebrew-workspace`
  distribution into `rebrew.workspace`; recoverage imports `rebrew.workspace`
  for `rebrew-project.toml` + coverage.db resolution.
- rebrew is now a required dependency rather than the optional `regen` extra.
  The `regen` extra is gone, `recoverage regen`, `serve --regen` and
  `POST /api/regen` work on a plain install, and the "install the extra" hint
  is gone.  A regen failure still exits 1 (or answers HTTP 500).

## [1.2.0] - 2026-09-13

### Changed

- **Regen calls rebrew in-process instead of spawning its CLI.**  `recoverage
  regen`, `serve --regen` and `POST /api/regen` load `rebrew-project.toml` once
  and call rebrew's `run_catalog` + `build_db` module functions inside the
  dashboard process, replacing the `rebrew` console-script subprocess (and its
  120-second timeout and process-group kill) introduced in 1.1.1.
  `RECOVERAGE_REBREW` is gone.  There is no timeout any more, so a regen always
  runs to completion, and the dashboard's threaded server keeps answering
  requests while it works.  `POST /api/regen` reports a failure as HTTP 500;
  the 504 timeout response is gone.
- rebrew is now an optional dependency, the `regen` extra (`pip install
  'recoverage[regen]'`).  Without it the regen commands exit 1 (or answer HTTP
  500) with an install hint; every other command keeps working without rebrew.

## [1.1.1] - 2026-09-13

### Fixed

- **Regen runs `rebrew` directly instead of `uv run rebrew`.**  The dashboard
  and `POST /api/regen` invoke the `rebrew` console script resolved from `PATH`
  (`RECOVERAGE_REBREW` overrides it), the way reportal resolves its engine.
  `uv run` is a developer toolchain runner: it resolves and may rewrite the
  workspace environment, needs uv and the network, and fails outright when the
  workspace pins a uv other than the installed one.  A missing `rebrew` now
  reports `rebrew not found on PATH; install it or set RECOVERAGE_REBREW`.

## [1.1.0] - 2026-09-13

### Added

- `/api/targets/<target>/data` carries `known_schema`: the schema versions this
  build understands (the server's `KNOWN_SCHEMA_VERSIONS`).  The addition is
  additive; the existing fields are unchanged.

### Changed

- Recoverage resolves `rebrew-project.toml`, the `db/coverage.db` path, the
  schema stamp and the read-only DB URI through the shared `rebrew-workspace`
  package, so the dashboard and rebrew cannot drift on the same workspace.  No
  command, route or on-disk format changes.
- The inlined index payload is back inside the initial TCP congestion window.
  The assembly fetch, its error formatting, and the highlight.js loading and
  highlighting moved from the inlined `app.js` into the deferred `detail.js`
  (about 500 compressed bytes).  Nothing changes visually: the Assembly pane
  fills in as soon as `detail.js` lands, the way the hex and data panes already
  did, and asm operand links still jump to their address.

### Fixed

- The SPA no longer hardcodes the schema versions it accepts.  It was pinned at
  3/4, so a v5 or v6 database with no section rows was reported as "this build
  does not understand the schema" (rebrew writes 6 today).  It now reads the
  payload's `known_schema`, and uses the neutral wording when the server does
  not send one.

## [1.0.0] - 2026-09-12

First stable release.  From 1.0.0 the HTTP API, the CLI, and the
`coverage.db` schema recoverage reads are frozen: a breaking change takes a
major version bump.

### Added

- Function detail panels (SPA **and** Potato mode) now show the latest
  `rebrew verify` record: `last_verify.similarity` (0–100 code-similarity
  score) alongside the existing byte-delta / diff-line count.  The score is
  read from the new `verify_results.similarity` column.

## [0.2.0] - 2026-08-18

### Added

- `/api/events` SSE stream — pushes `db-updated` when `coverage.db` changes;
  the SPA auto-refreshes (server now runs on a threaded WSGI server so the
  stream never blocks the dashboard).
- Batch function lookup: `POST /api/targets/<target>/functions` with
  `{"vas": [...]}` returns details in input order (incl. `last_verify`).
- Optional `--token` auth: `Authorization: Bearer`, `?token=`, or open
  `/?token=<token>` to set an HttpOnly cookie so the SPA works unchanged.
- `recoverage check --json` / `stats --json` — machine-readable output;
  infra errors exit 2 (database missing/unreadable).

### Changed

- All API error responses are standardized to
  `{"error", "code", "detail"}` (e.g. `not_found`, `rate_limited`).
- `--allow-remote` required to bind non-loopback; SSE streams capped at 32
  concurrent clients (thread-DoS guard); ETags are hashes of their
  components (no raw request strings in headers); static `/src`/`/original`
  serving resolves symlinks and verifies containment; JSON errors carry
  `Cache-Control: no-store`.
- `/api/targets/<t>/functions/<va>` accepts decimal VAs (the list emits
  `va` as an int — the round-trip previously 404'd); `/data?section=`
  with an unknown section 404s; memo/ETag/watcher are WAL-aware.

## [0.1.0] - 2026-08-08

First tagged release.  Recoverage is a coverage dashboard for binary-matching
decompilation projects: it serves the `coverage.db` produced by
`rebrew build-db` as a web dashboard, with a modern SPA and a retro
server-rendered "Potato Mode".

### Added

- **Dashboard**: VanJS SPA with a per-byte coverage grid (exact / reloc /
  near-match / stub / padding / data / thunk states), section tabs, search,
  status filters, and function detail panels (badges, C source, disassembly,
  hex inspector).
- **Potato Mode**: `/potato` — a pure server-side HTML table fallback with
  keyboard accesskeys, prev/next navigation, and the same detail panels.
- **REST API**: `/api/health`, `/api/targets`, per-target
  `stats`/`data`/`functions`/`functions/<va>`/`asm`/`sections/<section>/bytes`,
  and localhost-only `/api/regen` (re-runs `rebrew catalog` + `build-db`).
- **CLI**: `recoverage serve` (`--port`, `--bind`, `--no-open`, `--regen`,
  `--cors`), `stats`, `export` (JSON/CSV/Markdown), `check` (CI gate),
  `open`, `regen`.
- **Coverage DB support**: schema v4 (cells with label/parent_function,
  `section_cell_stats` view, functions with Ghidra/list names and thunk
  markers, verify_results imported by `build-db`).
- Function detail surfaces the last `rebrew verify` record (`last_verify`).
- Schema parity with rebrew is now pinned on the rebrew side:
  `tests/test_recoverage_contract.py` runs the real `catalog --data-json` →
  `build-db` pipeline on the fixture binary and asserts every table/column
  recoverage queries exists (cells.label/parent_function, verify_results,
  section_cell_stats view, ...), so a rebrew change that would break the
  dashboard is caught in rebrew's own suite.
- `tools/smoke.py` — end-to-end server smoke for CI: builds a synthetic
  `db/coverage.db` (the shared rebrew build-db schema v4), boots
  `recoverage serve`, and probes the SPA shell, health, targets/data/stats/
  functions APIs, and Potato Mode (7 probes).  `--expect-failure` asserts a
  corrupt DB is reported as `degraded` health rather than served as healthy.
  Wired into CI as a `smoke` job.
- **Deep-linking** — the SPA reads `?target=&fn=&section=&q=` from the URL
  (restoring state on load, `fn` winning over the localStorage last-function)
  and keeps the URL in sync on every change via `history.replaceState`.
  Reloads restore the selected function/section/search; links are shareable.

### Changed

- DB-gated tests now run in CI: a synthetic `coverage.db` is built by the
  test conftest when none exists (previously 57 tests silently skipped).
- C-source paths resolve against the project dir via `paths.sourceRoot` from
  `rebrew catalog` (previously anchored inside the package and never loaded).
- `/api/regen` has a server-side cooldown (429 + `retry_after`) matching the
  UI's throttle; the functions list and by-status stats exclude GLOBAL/DATA
  marker rows; search also matches hex `vaStart`.

### Fixed

- Potato Mode detail panel: `% if` template directives are now line-scoped
  (the Label row no longer always renders), and cell function entries (VA
  strings) are looked up by VA like the SPA/API, not by name.
- ETag caching: header lookup is case-insensitive; stale potato test
  assertions (accesskeys, detail markup) corrected to the shipped renderer.
- Potato Mode now emits a `<main>` landmark (with the existing skip-link) and
  `<caption>` on the coverage-map and functions tables — screen readers get
  table semantics instead of anonymous grids (impeccable audit).
- Icon buttons get a 44×44px touch target on coarse pointers
  (`@media (pointer: coarse)`) — desktop layout unchanged, WCAG 2.5.8 met on
  mobile (impeccable audit).
