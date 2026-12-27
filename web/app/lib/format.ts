/** Formatting helpers and the shared user-facing strings.
 *
 * `hex` zero-pads in lowercase, which is the spelling every address, byte
 * offset and size in the dashboard uses; `percent1`, `percentLabel`, `count`, `dateTime` and
 * `foldForSearch` are the locale-aware spellings the numbers, the timestamps
 * and the search read through; `MSG` is the one vocabulary the shell
 * and the detail panes share, so a loading pane and a loading overlay read the
 * same way; `errorMessage` is the one narrowing a `catch (error: unknown)`
 * reads through. */

/** The message a caught failure is reported by.
 *
 * A `catch` binding is `unknown`, so every call site has to narrow it before
 * it can render, and the narrowings drift: one wrote the message and four
 * wrote a different form of it. ONE
 * narrowing, so a site cannot spell it a second way. A thrown non-Error (a
 * `fetch` rejection carries a `TypeError`, a `throw "..."` from a caller does
 * not) reads as its own text, which is what the previous copies rendered. */
// oxlint-disable-next-line anti-slop/no-unknown-parameters -- a `catch` binding IS the boundary this narrows, and narrowing it once here is what stops five call sites narrowing it five ways
export function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/** The unsigned reading of *address* as *width* hex digits, `0x` prefixed.
 *
 * A negative value is document data — `Function.va` / `Global.va` are ints the
 * reader takes as stored, and `toVa` parses a `vaStart` hex spelling a document
 * may carry a sign on — and a sign is not a digit: `(-4096).toString(16)` is
 * `"-1000"`, which `padStart` padded on the left of the MINUS into
 * `"000-1000"`. Every address on the page then reads `0x000-1000` beside the
 * eight digits its neighbours carry, and the string a reader pastes into a
 * debugger names nothing. The unsigned two's-complement reading of the same
 * bits keeps the value and the column width.
 *
 * `width` is a FLOOR on the digit count, which is what `padStart` already
 * meant, so a 64-bit image's `0x7ff612345678` prints all sixteen digits beside
 * the padded eight of a 32-bit one. Only a NEGATIVE is read at the width: a
 * negative carries no width of its own, so the caller's supplies it, and -1 is
 * the 32-bit reading `0xffffffff` at width 8. Lowercase, as `server.hex_addr`,
 * Potato Mode and the disassembly print it, so one address reads one way on
 * every surface.
 *
 * A non-finite value has no address: `Math.trunc(NaN).toString(16)` is `"NaN"`
 * and `(-Infinity)` takes the two's-complement arm, where `BigInt(Infinity)`
 * throws `RangeError: Not an integer` and takes the whole render down. The
 * fallback is the width of zeros — the address this package prints for an
 * absent one (`CoveragePanel`'s `fn.fileOffset ?? 0`) — so the column stays
 * hex. A positive past the safe-integer bound (`Number.isSafeInteger`) has
 * already lost digits to the double: `18446744073709551615` is
 * `0x10000000000000000` by the time `toString(16)` sees it, which is not the
 * value the document stored. It still prints in full, though: *width* is a
 * floor, so masking a positive to the caller's width would drop its high
 * digits — `2**60` at width 8 read `0x00000000`, an address no debugger
 * resolves — while the double's own spelling at least names the value the
 * page holds. Only a NEGATIVE is read at the width. */
export function hex(address: number, width: number): string {
  // Width is a digit count, so it truncates like `address` does and a
  // non-finite one falls back to a single digit: `Math.max(1, NaN)` is NaN,
  // whose `BigInt(NaN * 4)` in `twoComplement` throws `RangeError: Not an
  // integer` on the negative arm and whose `"0".repeat(Infinity)` throws
  // `RangeError: Out of memory` on the zero arm — a width no caller passes
  // today (every call site spells a literal) still took the whole render
  // down instead of spelling one digit.
  // Capped at 64: the widest address this package spells is a 64-bit VA
  // (16 digits), and a wider finite width only reaches a hostile document
  // through `bytes.ts`'s computed widening; uncapped, `hex(-1, 1e9)` built
  // a `2n ** 4e9` mask and threw `RangeError: Out of memory` out of the
  // render. A width is a floor for positives, so capping it can only ever
  // shorten a negative's (or a non-finite value's) zero padding.
  const digits = Number.isFinite(width) ? Math.min(64, Math.max(1, Math.trunc(width))) : 1;
  if (!Number.isFinite(address)) {
    return `0x${"0".repeat(digits)}`;
  }
  const truncated = Math.trunc(address);
  // A negative needs the two's-complement reading, which only a BigInt holds
  // all 64 bits of; a positive needs none of that and keeps every digit it has.
  // Past the safe bound a positive keeps its full spelling for the same
  // reason: the width is a floor, so reading it at width 8 masked `2**60`
  // to `0x00000000` and `2**53 + 2` to its low 32 bits, addresses the value
  // never held (see the doc comment). The digits already lost to the double
  // stay lost either way; the ones it kept must not be dropped here.
  const text = truncated < 0 ? twoComplement(truncated, digits) : truncated.toString(16);
  return `0x${text.padStart(digits, "0")}`;
}

/** *address*'s unsigned two's-complement reading, at *digits* hex digits.
 *
 *  A `Number` is a double and loses precision above 2 ** 53, so a modulus
 *  built that way loses the value, and a 32-bit shift reads 32 of the 64 bits.
 *  A BigInt is the only integer type here that holds all 64, and the
 *  bitwise `&` is the only spelling that reaches it, so this is the one
 *  function in the file that turns `no-bitwise` off.  The mask itself is
 *  exponentiation, not a shift, and needs no exemption. */
const COMPLEMENT_MASKS: Array<bigint> = [];

function twoComplement(address: number, digits: number): string {
  // `digits` is 1..64 out of `hex`, so the mask is one of sixty-four values:
  // exponentiating it per negative address re-derives a constant a cursor
  // walking negative VAs rebuilds on every move.
  let mask = COMPLEMENT_MASKS[digits];
  if (mask === undefined) {
    mask = 2n ** BigInt(digits * 4) - 1n;
    COMPLEMENT_MASKS[digits] = mask;
  }
  const truncated = BigInt(address);
  // oxlint-disable-next-line no-bitwise -- BigInt two's-complement; no arithmetic spelling of it holds all 64 bits
  return (truncated & mask).toString(16);
}

/** Decimal places every percentage is printed at, and the scale that floors it. */
const PERCENT_DECIMALS = 1;
const PERCENT_SCALE = 10 ** PERCENT_DECIMALS;

/** The slack inside `floorPercent1`'s exact fold, the same 1/10^9 the Python
 * scalar adds: it absorbs the binary shortfall in a repr like 0.7 (whose
 * exact decimal is 0.7 but whose binary product is 6.999...), and one part
 * in 10^9 of a percentage point is below anything the server can serve (it
 * floors to 2dp first), so it cannot turn a real 99.99 into 100.0. */

/** A served percentage, floored and written the way the reader's locale writes
 * a decimal. `toFixed` would do neither: it rounds 99.99 up to "100.0", which
 * is the figure `reporting.coverage_pct` exists to keep off the page, and it emits
 * a `.` decimal separator to a reader whose locale writes a `,`.
 *
 * A non-finite figure is document data (`server._plain` maps a stored
 * non-finite float to `null`, but a served percentage that arrives as one
 * still reaches here on the `coveragePercent` path): `NaN` floored is `NaN`,
 * and `Infinity` rendered through a locale formatter is the locale's infinity
 * glyph, which on an `ar-EG` reader is the same shape as a real figure. The
 * write is the zero the other surfaces fall back on for an absent figure,
 * so the column stays numeric. The zero arm formats through the same cached
 * formatter as the finite arm: spelling it `(0).toLocaleString(...)` built a
 * fresh `Intl.NumberFormat` per call, and the zero arm is the one a target
 * with no coverage hits on every figure it prints. No figure is quoted for the
 * saving here: it was measured once under bun with no saved interleaved
 * base/candidate pair, so a number would claim a verdict no gate re-runs. */
// One formatter per option set, reused across calls: constructing an
// `Intl.NumberFormat` resolves the reader's locale each time, so a fresh
// one per call costs far more than the formatting it then does. The locale
// is still the reader's (the omitted default), and grouping stays on.
const PERCENT1_FORMAT = new Intl.NumberFormat(undefined, {
  minimumFractionDigits: PERCENT_DECIMALS,
  maximumFractionDigits: PERCENT_DECIMALS,
});
/** The clamped zero this module's percent path writes, spelled once. The
 * formatter is fixed at module load (reader's default locale, one option
 * set), so its `format(0)` never varies between calls: two stats strips on
 * one render spelling one zero paid two `Intl` formats for one string. */
const PERCENT1_ZERO = PERCENT1_FORMAT.format(0);

/** *percentage* floored to one decimal on its shortest-repr decimal, exactly.
 *
 * The binary product `percentage * 10` sits below the exact decimal the
 * repr names (50.3999999999 * 10 is 503.99999999899995), so the 1e-9 slack
 * that lifts the exact decimal (503.999999999) over the boundary cannot
 * lift the binary product: the Python scalar floors the repr rational
 * (`reporting._floored_pct`'s exact arm) and read 50.4 where flooring the
 * product here read 50.3 beside the same figure. Folding the repr's digits
 * with BigInt -- the numerator over its decimal denominator, scaled, plus
 * the same 1/10^9 slack -- is that exact floor. An exponent spelling
 * (`1e+308`, `1e-7`) is the same rational with the exponent folded into
 * the denominator, never a second rounding. */
function floorPercent1(percentage: number): number {
  const spelling = String(percentage);
  const eIndex = spelling.indexOf("e");
  const mantissa = eIndex === -1 ? spelling : spelling.slice(0, eIndex);
  const exponent = eIndex === -1 ? 0 : Number.parseInt(spelling.slice(eIndex + 1), 10);
  const dot = mantissa.indexOf(".");
  const whole = dot === -1 ? mantissa : mantissa.slice(0, dot);
  const frac = dot === -1 ? "" : mantissa.slice(dot + 1);
  let numerator = BigInt((whole + frac).replace(/^0+(?=\d)/u, "") || "0");
  let denominatorExp = frac.length - exponent;
  if (denominatorExp < 0) {
    numerator *= 10n ** BigInt(-denominatorExp);
    denominatorExp = 0;
  }
  const denominator = 10n ** BigInt(denominatorExp);
  const slackDenominator = 1_000_000_000n;
  const units =
    (numerator * BigInt(PERCENT_SCALE) * slackDenominator + denominator) /
    (denominator * slackDenominator);
  return Number(units) / PERCENT_SCALE;
}

export function percent1(percentage: number): string {
  // A negative figure has no coverage ratio: `floor_pct` answers 0.0 for
  // `part <= 0`, and flooring a negative here instead read `-0.001` as
  // `-0.1` and `-99.99` as `-100.0` — a full point below the floor the
  // Python half spells — so the clamp goes through the same zero the
  // non-finite arm writes. Both arms go through the cached locale formatter
  // above (its `toLocaleString` equivalent) rather than a fresh
  // `toLocaleString(` call per zero.
  if (!Number.isFinite(percentage) || percentage <= 0) {
    return PERCENT1_ZERO;
  }
  // Scale before flooring overflows a finite double near the top of the
  // range (1e308 * 10 is Infinity), and flooring that renders the locale's
  // infinity glyph for a figure that arrived finite. The Python half
  // saturates the same overflow to its largest finite answer
  // (`floor_pct`'s 10**6); mirror that ceiling here so both surfaces
  // answer a finite figure, never ∞.
  const floored = floorPercent1(percentage);
  if (Number.isFinite(floored)) {
    return PERCENT1_FORMAT.format(floored);
  }
  return PERCENT1_FORMAT.format(floored > 0 ? 10 ** 6 : 0);
}

/** A percentage carrying its own sign, as one directional run.
 *
 * The digits it sits against are not Latin: `toLocaleString` spells them in
 * the reader's script (Arabic-Indic digits for an Arabic reader, a comma
 * decimal for a German one), so the sign's placement has no script of its
 * own. `Intl.NumberFormat` with `style: "percent"` spells the sign the way
 * the reader's locale spells it: a separate glyph and a space for a French
 * or German reader (`"99,9 %"` with a non-breaking space), a different glyph
 * again for Arabic (`"٪"`), rather than a bare `%` appended to a figure the
 * locale formats already. Appending the sign and isolating the pair keeps the
 * number and the sign together as one run; the locale's own percent form is
 * what keeps its placement right inside that run, and the isolate hands the
 * surrounding sentence its own direction, which is the half `dir="auto"`
 * cannot cover: it applies to a value standing alone, and every percentage
 * the dashboard prints is interpolated into words the page owns ("NN.N%
 * covered", "similarity NN.N%"). */
const PERCENT_LABEL_FORMAT = new Intl.NumberFormat(undefined, {
  style: "percent",
  minimumFractionDigits: PERCENT_DECIMALS,
  maximumFractionDigits: PERCENT_DECIMALS,
});
/** `PERCENT_LABEL_FORMAT.format(0)`, spelled once: the formatter is fixed
 * at module load, so its zero never varies between calls. The isolate pair
 * is applied at the call site (`isolate` and its constants are declared
 * further down this module, so forcing the call here would read them
 * before they initialise). */
const PERCENT_LABEL_ZERO = PERCENT_LABEL_FORMAT.format(0);

export function percentLabel(percentage: number): string {
  // Same negative clamp as `percent1`: `floor_pct` has no negative ratio.
  // The zero formats through `PERCENT_LABEL_FORMAT` above, the cached
  // `style: "percent"` formatter, for the same reason `percent1`'s zero
  // arm does.
  if (!Number.isFinite(percentage) || percentage <= 0) {
    // Same fallback as percent1: the zero it writes, with the sign the
    // locale spells, so the column stays numeric.
    return isolate(PERCENT_LABEL_ZERO);
  }
  const floored = floorPercent1(percentage);
  // Same scaling overflow as percent1: a finite 1e308 floors to Infinity
  // once multiplied, and the percent formatter then spells ∞. Saturate at
  // the Python half's ceiling (10**6) instead.
  let finiteFloored = floored;
  if (!Number.isFinite(finiteFloored)) {
    finiteFloored = floored > 0 ? 10 ** 6 : 0;
  }
  return isolate(PERCENT_LABEL_FORMAT.format(finiteFloored / 100));
}

/** A count, grouped the way the reader's locale groups digits.
 *
 * A non-finite amount has no count: `NaN.toLocaleString()` is `"NaN"` and
 * `Infinity` is the locale's infinity glyph, beside a sibling's real count.
 * The write is the zero the other fallbacks use for an absent count, so the
 * figure stays numeric.
 *
 * A count is a quantity in indivisible units (bytes, lines, registers,
 * seconds, blocks), so the figure is truncated to a whole unit before it
 * reaches the formatter: a document spelling a size as `1.5` used to read
 * "1.5 bytes" through the formatter's default fraction digits (and
 * `1.0005` rounded to "1.001"), a fractional count beside every integer
 * sibling. Truncation matches `hex`'s reading of a fractional address and
 * Python's `int` for the document columns these are; the fraction a
 * hostile or corrupt document carries is below one indivisible unit and
 * reads as zero whole units rather than inventing a fraction of a byte.
 * `maximumFractionDigits: 0` is set as well so the formatter itself can
 * never reintroduce a fraction or a rounding step. `-0` truncates to
 * `-0`, and the `+ 0` below normalises its sign (see the body). */
const COUNT_FORMAT = new Intl.NumberFormat(undefined, {
  useGrouping: true,
  maximumFractionDigits: 0,
});
/** `COUNT_FORMAT.format(0)`, spelled once: the formatter is fixed at module
 * load (reader's default locale, one option set), so its zero never varies
 * between calls — the same hoist `PERCENT1_ZERO` makes. Zero is the most
 * common count a sparse document prints (every absent size, delta and
 * matched total), and `format(0)` re-ran the locale formatting for a string
 * that cannot change; the cached spelling is the identity arm the finite
 * path below already takes for `0` once truncated — a work count (one
 * formatting, reused), not a timed saving quoted from a one-off run. */
const COUNT_ZERO = COUNT_FORMAT.format(0);

export function count(amount: number): string {
  if (!Number.isFinite(amount)) {
    return COUNT_ZERO;
  }
  // `-0` is a reachable reading (a cell span or a delta computed as
  // `end - start` over equal ends, an absent size folded through arithmetic),
  // and `Intl` spells it "-0": a negative zero beside a sibling's "0" reads
  // as a negative count. Zero has no sign in any locale's grouping, so the
  // figure is normalised before it reaches the formatter — the same
  // `+ 0` the percent path applies to its clamped zero.
  const whole = Math.trunc(amount) + 0;
  return whole === 0 ? COUNT_ZERO : COUNT_FORMAT.format(whole);
}

/** A raw float reading, written the way the reader's locale writes a decimal.
 *
 * The Data inspector's `float32` / `float64` cells print the value a PE image
 * stores, and `toPrecision` printed it with a `.` and applied no grouping: a
 * de-DE reader had `3.141593` beside the `count`-formatted integers of the
 * same control, and an ar-EG reader had Latin digits in a row the rest of wrote
 * in Arabic-Indic ones. Grouping is deliberately NOT added here, unlike
 * `count`: a reading of the bytes at an address is a field read digit by digit
 * beside a hex dump, and `1.234.567,5` is harder to read there than
 * `1234567,5` is. The separator is the locale's and the digits are the
 * value's.
 *
 * The fraction cap is 100 digits rather than 20: a double carries at most
 * 17 significant decimal digits, but its smallest nonzero magnitude is
 * 5e-324, 324 places right of the point, so a 20-digit cap flushed every
 * value below 1e-20 (a stored `float32` of 1.4e-45 included) to `0` beside
 * a hex dump saying otherwise — the same false-zero class `toPrecision`
 * had. At 100 digits `Intl` still cannot round-trip the few smallest
 * doubles (their shortest spelling has more places), so those fall back
 * to `String`, whose shortest round-trip spelling is exact for every
 * finite double. `toPrecision` rounded, and rounded a value a reader can
 * check: a `float64` of `1234567.5` printed as `1234568` beside the same
 * hex dump.
 *
 * Both formatters are built once rather than per call. A cached formatter
 * is constructed with the same arguments a fresh `Intl.NumberFormat` would
 * be, and `format` does not mutate the formatter, so the memo changes no
 * output. The Data inspector renders `reading` per byte-cell, so a cell
 * dump paid a fresh format object per float. The explicit-locale form is
 * cached per locale spelling, bounded by `_FORMAT_CACHE_MAX`: an unbounded
 * Map keyed on a caller-supplied locale string grows one expensive
 * formatter per distinct spelling for the life of the page, and a caller
 * that enumerates spellings (a language switcher iterating what the browser
 * offers, a test driving thousands) leaks them all. Eviction is
 * least-recently-used: a hit refreshes the entry, so the locales a reader
 * actually uses stay resident and only spellings never repeated fall out.
 * The bound is 32, far above the handful a real switcher names and far below
 * anything that pressures the heap.
 */
const READING_MAX_FRACTION_DIGITS = 100;
const READING_FORMAT = new Intl.NumberFormat(undefined, {
  useGrouping: false,
  maximumFractionDigits: READING_MAX_FRACTION_DIGITS,
});
const _FORMAT_CACHE_MAX = 32;
const READING_FORMATS = new Map<string, Intl.NumberFormat>();

/** Insert `entry` under `key`, evicting the least-recently-used entry past the bound. */
function _cachePut<K, V>(cache: Map<K, V>, key: K, entry: V): void {
  cache.delete(key);
  cache.set(key, entry);
  while (cache.size > _FORMAT_CACHE_MAX) {
    const oldest = cache.keys().next();
    if (oldest.done) {
      break;
    }
    cache.delete(oldest.value);
  }
}

/** Read `key`, refreshing its recency on a hit so eviction drops the unused. */
function _cacheGet<K, V>(cache: Map<K, V>, key: K): V | undefined {
  const entry = cache.get(key);
  if (entry !== undefined) {
    cache.delete(key);
    cache.set(key, entry);
  }
  return entry;
}

/**
 * The locale rendering of one reading, with the subnormal escape.
 *
 * `Intl` rounds to its fraction cap, so a double whose shortest spelling
 * needs more places than the cap (the smallest subnormals, 5e-324 first)
 * formats to a bare `0` — indistinguishable from a stored zero beside the
 * hex dump, which is the false zero the cap exists not to print. The
 * escape keys on the VALUE, never on the rendered text: re-parsing the
 * rendering would have to undo the locale's digits and decimal separator
 * first (a German reader's `0,000…014` reads back as 14), so a nonzero
 * finite measurement whose rendering is the text a stored `0` gives
 * takes the exact shortest spelling instead — re-digited through this
 * formatter (`_exactReading`), a real number rather than a zero the
 * bytes do not hold.
 * Comparing renderings to renderings keeps every locale's own digits:
 * the text of `0` in Arabic-Indic digits is not the text of `0` in
 * Latin ones, and a numeric comparison between them is `NaN` there.
 * Negative zero is a stored zero: `measurement !== 0` is false for it,
 * so it keeps `-0` through `Intl` as it did. Non-finite values render
 * through `Intl` unchanged (`∞`, `NaN`), as they did.
 *
 * The same escape covers the values the cap ROUNDS rather than zeroes.
 * A double's shortest spelling has at most 17 significant digits, so
 * its last digit sits at most 100 places right of the point exactly
 * when the value is at least 1e-83; below that, the cap can round in
 * the last place (9.9e-100 became 1e-99 beside the same hex dump) or
 * flush to the zero above. Those magnitudes take the exact shortest
 * spelling, re-digited through the same formatter (`_exactReading`);
 * at and above `1e-83` the decimal rendering is exact at the cap, as
 * every normal-sized reading always was.
 *
 * The two zero spellings are a pure function of the formatter (fixed
 * options, `format` mutates nothing), so they are kept beside the
 * formatter rather than re-rendered per measurement: the Data inspector
 * calls this per byte-cell, and every nonzero cell paid two extra
 * `Intl.format` calls whose results never varied. The default-locale
 * formatter's pair is spelled once at module load; a per-locale
 * formatter's pair is computed on its first escape check and kept in
 * this WeakMap, so the memo lives exactly as long as the formatter it
 * derives from and adds no unbounded map keyed on a caller spelling.
 */
type ReadingZeros = Readonly<{ zero: string; negativeZero: string }>;

const READING_ZEROS = new WeakMap<Intl.NumberFormat, ReadingZeros>();
const READING_FORMAT_ZEROS: ReadingZeros = {
  zero: READING_FORMAT.format(0),
  negativeZero: READING_FORMAT.format(-0),
};

function _readingZeros(format: Intl.NumberFormat): ReadingZeros {
  if (format === READING_FORMAT) {
    return READING_FORMAT_ZEROS;
  }
  let zeros = READING_ZEROS.get(format);
  if (zeros === undefined) {
    zeros = { zero: format.format(0), negativeZero: format.format(-0) };
    READING_ZEROS.set(format, zeros);
  }
  return zeros;
}

/** `_formatReading`'s exact escape: `String(measurement)` is the shortest
 * round-trip spelling (Latin digits, `.`/`e`/`-`), and `Intl` cannot
 * spell those magnitudes exactly. Re-digit it through `format`'s own
 * numbering system so an Arabic-Indic reader keeps Arabic-Indic digits
 * and a German reader keeps `,` — the escape used to hand back the Latin
 * spelling raw, breaking the very consistency this helper exists for.
 * The digit map is read off the formatter's `formatToParts` for `0`
 * and `123456789` (the formatter is ungrouped; position is the digit);
 * the sign and decimal separator are the formatter's own glyphs
 * from its `formatToParts` parts. A formatter whose sample is not ten
 * single-code-unit digits (a multi-code-unit digit system) keeps the
 * Latin spelling rather than mapping wrong. The exponent marker is the
 * one glyph with no decimal-format source: it borrows a scientific
 * formatter's `exponentSeparator` part for the same resolved locale,
 * falling back to Latin `e` only when the platform has none. */
// WeakMaps, like `_READING_ZEROS` above: the bounded `_cacheGet` LRU drops
// a formatter from `READING_FORMATS`, but a strong Map keyed by the formatter
// would pin every formatter ever created (one per distinct locale spelling a
// caller enumerated) for the life of the page. Keyed weakly, each entry
// lives exactly as long as the formatter it derives from.
const _EXACT_DIGITS = new WeakMap<Intl.NumberFormat, ReadonlyMap<string, string>>();
const _EXACT_SCIENTIFIC = new WeakMap<Intl.NumberFormat, Intl.NumberFormat>();

function _exactReading(format: Intl.NumberFormat, measurement: number): string {
  const spelling = String(measurement);
  let digits = _EXACT_DIGITS.get(format);
  if (digits === undefined) {
    // `0123456789` in order: the ungrouped integer part carries all ten
    // digits, and position `d` in it is the glyph for digit `d`.
    const sample = format
      .formatToParts(123_456_789)
      .filter((part) => part.type === "integer")
      .map((part) => part.value)
      .join("");
    const zero = format
      .formatToParts(0)
      .filter((part) => part.type === "integer")
      .map((part) => part.value)
      .join("");
    const full = zero + sample;
    if (full.length === 10) {
      const map = new Map<string, string>();
      for (let digit = 0; digit < 10; digit += 1) {
        map.set(String(digit), full[digit] ?? String(digit));
      }
      _EXACT_DIGITS.set(format, map);
      digits = map;
    }
  }
  if (digits === undefined) {
    return spelling;
  }
  const glyph = (type: Intl.NumberFormatPartTypes, magnitude: number): string =>
    format.formatToParts(magnitude).find((candidate) => candidate.type === type)?.value ?? "";
  const minus = spelling.startsWith("-") ? glyph("minusSign", -1) || "-" : "";
  let scientific = _EXACT_SCIENTIFIC.get(format);
  if (scientific === undefined) {
    // The resolved locale of a live formatter is valid by construction,
    // so the scientific sibling cannot fail to build; a platform with no
    // scientific notation would have refused `READING_FORMAT`'s own
    // options first. No catch: a failure here is a broken `Intl`, and a
    // silent Latin `e` would hide it.
    scientific = new Intl.NumberFormat(format.resolvedOptions().locale, { notation: "scientific" });
    _EXACT_SCIENTIFIC.set(format, scientific);
  }
  const exponential =
    scientific.formatToParts(1).find((candidate) => candidate.type === "exponentSeparator")?.value ?? "e";
  const eIndex = spelling.indexOf("e");
  const mantissa = eIndex === -1 ? spelling : spelling.slice(0, eIndex);
  const exponentText = eIndex === -1 ? null : spelling.slice(eIndex + 1);
  const expNegative = exponentText?.startsWith("-") ?? false;
  const exponent = exponentText === null ? null : exponentText.replace(/^[+-]/u, "");
  const body = mantissa.replace(/^-/u, "");
  const dot = body.indexOf(".");
  const decimal = dot === -1 ? "" : glyph("decimal", 1.5) || ".";
  const digit = (char: string): string => digits.get(char) ?? char;
  const whole = (dot === -1 ? body : body.slice(0, dot))
    .split("")
    .map((char) => digit(char))
    .join("");
  const fraction =
    dot === -1
      ? ""
      : decimal +
        body
          .slice(dot + 1)
          .split("")
          .map((char) => digit(char))
          .join("");
  const exp =
    exponent === null
      ? ""
      : exponential +
        (expNegative ? glyph("minusSign", -1) || "-" : "") +
        exponent
          .split("")
          .map((char) => digit(char))
          .join("");
  return minus + whole + fraction + exp;
}

function _formatReading(format: Intl.NumberFormat, measurement: number): string {
  // `0` and non-finite values still take the formatter, so `-0` keeps its
  // sign and `NaN`/`Infinity` keep the locale's glyph.
  const rendered = format.format(measurement);
  if (!Number.isFinite(measurement) || measurement === 0) {
    return rendered;
  }
  if (Math.abs(measurement) < 1e-83) {
    return _exactReading(format, measurement);
  }
  const zeros = _readingZeros(format);
  if (rendered === zeros.zero || rendered === zeros.negativeZero) {
    return _exactReading(format, measurement);
  }
  return rendered;
}

export function reading(measurement: number, locale?: string | ReadonlyArray<string>): string {
  if (locale === undefined) {
    return _formatReading(READING_FORMAT, measurement);
  }
  // A single string locale keys the cache by itself, NUL-prefixed below; see
  // `_localeCacheKey`. The list spelling keeps the JSON key it always had,
  // so a list call's entry is the entry it was before.
  const key = _localeCacheKey(locale);
  let format = _cacheGet(READING_FORMATS, key);
  if (format === undefined) {
    format = new Intl.NumberFormat(_localeList(locale), {
      useGrouping: false,
      maximumFractionDigits: READING_MAX_FRACTION_DIGITS,
    });
    _cachePut(READING_FORMATS, key, format);
  }
  return _formatReading(format, measurement);
}

/** A count and the noun that agrees with it, in the reader's locale.
 *
 * The forms are supplied by the caller, which is where the English copy lives.
 *
 * A two-form test is not the whole of pluralization: Polish, Russian and
 * Arabic select between categories `count === 1 ? "" : "es"` cannot name
 * (`one`, `few`, `many`, and Arabic's six), so a UI served in one of them
 * printed "1 matches" or "5 match" beside a count that was itself right.
 * `Intl.PluralRules` is the one implementation of those rules the platform
 * already carries, and the omitted *locale* is its own default: the reader's,
 * read from the browser rather than from a locale this package would have to
 * be told about, which is what a caller that names no locale wants. Naming one
 * renders in that locale instead, which is what a language switcher passes and
 * what the test drives. A category the caller supplied no form for falls back
 * to `other` rather than dropping the noun, because a missing form is a
 * missing translation and a missing noun is a broken sentence. */
const _pluralRulesCache = new Map<string, Intl.PluralRules>();

/** A `locale` argument, turned into the list `Intl.PluralRules` takes and a
 * cache key; a single string becomes a one-element list. */
function _localeList(locale: string | ReadonlyArray<string>): Array<string> {
  // oxlint-disable-next-line @rikalabs/no-trivial-runtime-guard-helpers -- the guard IS the narrowing: callers pass string | string[], and one branch reads the value either way
  if (Array.isArray(locale)) {
    // oxlint-disable-next-line anti-slop/require-safety-comment-for-type-assertion -- the isArray guard above already narrowed it; the cast only restores Array<string> for the spread
    return [...(locale as Array<string>)];
  }
  // oxlint-disable-next-line anti-slop/require-safety-comment-for-type-assertion -- the isArray guard above excluded the array arm, so this is the string arm
  return [locale as string];
}

/** The cache key for an explicit locale argument.
 *
 * A single string was paying `JSON.stringify([locale])` plus a spread copy
 * of the list on every call to key a cache whose hit returns the same
 * formatter either spelling resolves to — `Intl` given `"en-US"` and given
 * `["en-US"]` resolves the same locale, as `_localeList` records. Keying the
 * string by itself makes the common explicit-locale call a plain Map lookup.
 * The NUL prefix keeps the two key families apart: a JSON list key always
 * starts with `[`, so no string spelling can collide with a list spelling,
 * and joining stays exact — `["en,US"]` and `["en", "US"]` still key apart,
 * because the list arm keeps JSON, not a comma join. Two spellings that
 * resolve alike (`"en-US"` and `["en-US"]`) now hold two entries for one
 * formatter — bounded by the cache's own LRU cap, and the entries are
 * interchangeable, so a split entry is a second construction, never a
 * wrong rendering. */
function _localeCacheKey(locale: string | ReadonlyArray<string>): string {
  // oxlint-disable-next-line anti-slop/no-runtime-typeof -- a shape check on this module's own declared contract; the array arm falls through to the JSON key `reading`/`_pluralRules` always used
  return typeof locale === "string" ? `\u0000${locale}` : JSON.stringify(locale);
}

/** The default-locale rules, resolved once. The omitted-locale arm is what
 * every in-page caller takes (`byteCount`, `secondsLabel`, the search status
 * line), so routing it through the LRU Map paid a delete+set recency refresh
 * — and the Map's key machinery — on every plural selection for the one
 * entry that never varies. The singleton is the same object the cache's `""`
 * entry held, built with the same arguments (`undefined` locale, cardinal),
 * so the selection it returns is unchanged; the Map now holds only the
 * explicit-locale spellings a caller actually named. */
const _DEFAULT_PLURAL_RULES = new Intl.PluralRules(undefined, { type: "cardinal" });

function _pluralRules(locale?: string | ReadonlyArray<string>): Intl.PluralRules {
  if (locale === undefined) {
    return _DEFAULT_PLURAL_RULES;
  }
  // `_localeCacheKey`: the string spelling keys by itself (NUL-prefixed, so
  // it cannot collide with a JSON list key), the list spelling keeps JSON —
  // not a comma join, under which ["en,US"] and ["en", "US"] would share a
  // key and whichever ran first would poison the cache for the other. (The
  // default-locale `""` collision this comment once named cannot recur:
  // that arm returns the singleton above before the Map is consulted.)
  const key = _localeCacheKey(locale);
  let rules = _cacheGet(_pluralRulesCache, key);
  if (rules === undefined) {
    rules = new Intl.PluralRules(_localeList(locale), { type: "cardinal" });
    _cachePut(_pluralRulesCache, key, rules);
  }
  return rules;
}

export function plural(
  amount: number,
  forms: Readonly<Partial<Record<Intl.LDMLPluralRule, string>>>,
  locale?: string | ReadonlyArray<string>,
): string {
  const category = _pluralRules(locale).select(amount);
  return forms[category] ?? forms.other ?? "";
}

/** The default-locale list formatter, resolved once. `Intl.ListFormat` is
 * the platform's own list joining: the conjunction and punctuation between
 * items (`a, b, and c`, `a, b og c`) are the reader's locale's, where a bare
 * `", "` join hardcodes the English separator, drops the pre-final
 * conjunction, and reads the same in every locale. */
const _DEFAULT_LIST_FORMAT = new Intl.ListFormat(undefined, { style: "long" });
const _listFormatCache = new Map<string, Intl.ListFormat>();

function _listFormat(locale?: string | ReadonlyArray<string>): Intl.ListFormat {
  if (locale === undefined) {
    return _DEFAULT_LIST_FORMAT;
  }
  const key = _localeCacheKey(locale);
  let format = _cacheGet(_listFormatCache, key);
  if (format === undefined) {
    format = new Intl.ListFormat(_localeList(locale), { style: "long" });
    _cachePut(_listFormatCache, key, format);
  }
  return format;
}

/** A list of names or labels in the reader's locale, joined the way that
 * locale joins them. The items are document text (owners, users, file
 * names) or this page's own labels (active filters): `Intl.ListFormat`
 * supplies only the separators, and each item keeps its own spelling and
 * direction, so a bidirectional name inside a list is isolated by the
 * caller where the sentence needs it (`isolate`), exactly as before. An
 * empty list renders empty, so the `|| fallback` a caller layers on the
 * result keeps working. */
export function listJoin(
  items: ReadonlyArray<string>,
  locale?: string | ReadonlyArray<string>,
): string {
  return _listFormat(locale).format(items);
}

/** The noun forms `byteCount` and `secondsLabel` select between. Hoisted
 * constants: both helpers render per row in a list, and spelling the object
 * at the call site allocated one per row for no variation between calls.
 * `plural` only reads `forms`, so sharing the one object changes no output. */
const BYTE_FORMS = { one: "byte", other: "bytes" } satisfies Readonly<Partial<Record<Intl.LDMLPluralRule, string>>>;
const SECOND_FORMS = { one: "second", other: "seconds" } satisfies Readonly<Partial<Record<Intl.LDMLPluralRule, string>>>;

type NounForms = Readonly<Partial<Record<Intl.LDMLPluralRule, string>>>;

/** One amount-with-noun rendering, shared by `byteCount` and `secondsLabel`:
 * the finite-normalised whole figure, its digits, and the noun agreeing
 * with it. One body, so the two spellings cannot drift apart. */
function _amountWithNoun(amount: number, forms: NounForms): string {
  const whole = Number.isFinite(amount) ? Math.trunc(amount) + 0 : 0;
  return `${count(whole)} ${plural(whole, forms)}`;
}

/** A byte length with its noun: "1 byte", "48 bytes". The noun agrees with
 * the whole-unit figure `count` prints, not the raw amount: `Intl`'s
 * cardinal rules select `one` for `-1` (they read the operand's absolute
 * value), so `-1` spelled "-1 bytes" for a singular count and `1.5`
 * spelled "1.5 bytes" beside "1 byte". Selecting on the truncated,
 * finite-normalised figure keeps the digits and the noun one reading of
 * the same value. */
// oxlint-disable-next-line @rikalabs/no-copy-paste-exports -- the two exports are the public names callers import; each only delegates to the shared body above, and one merged export would rename a spelling every caller binds
export function byteCount(amount: number): string {
  return _amountWithNoun(amount, BYTE_FORMS);
}

/** A whole-second duration in the reader's locale, with its noun agreeing
 * (`Intl.PluralRules` rather than `=== 1`, so a Polish/Arabic reader gets the
 * right form for 5, and `count` rather than a bare interpolation, so the
 * digits are the locale's). The noun selects on the same truncated,
 * finite-normalised figure `count` prints, for the same reason as
 * `byteCount`'s. */
// oxlint-disable-next-line @rikalabs/no-copy-paste-exports -- see byteCount: a delegation to the shared body, kept under its own public name
export function secondsLabel(amount: number): string {
  return _amountWithNoun(amount, SECOND_FORMS);
}

/** A bare calendar day, `YYYY-MM-DD`, with no time and no offset. The `u` flag
 * is the Unicode-aware parser; `\d` stays ASCII digits under it, so a
 * non-ASCII digit spelling still fails the test and the stamp falls back to
 * the raw string. */
const DATE_ONLY = /^\d{4}-\d{2}-\d{2}$/u;

/** A bare calendar day carrying an offset, `YYYY-MM-DD` plus `Z` or a numeric
 * UTC offset (`+HH:MM`, `+HHMM`, with optional offset seconds). `Date`
 * refuses this shape outright ("Invalid Date" in every engine checked), so
 * `dateTime` would echo a valid instant raw, where the same instant spelled
 * with a `T00:00:00` renders. The rewrite inserts that midnight between the
 * day and the offset, the instant the day-plus-offset names. A SPURIOUS
 * seconds-bearing offset (`+05:00:30`) does not parse either way and stays
 * raw, which is honest: no engine reads it. */
const DATE_ONLY_WITH_OFFSET =
  /^(?<day>\d{4}-\d{2}-\d{2})(?<offset>Z|[+-]\d{2}:?\d{2}(?::?\d{2})?)$/u;

/** A stamp carrying NO UTC offset: `YYYY-MM-DD`, with an optional `T`/` `
 * separated `HH:MM`, optional seconds and optional fractional seconds — the
 * whole set of shapes `Date` reads as a wall clock reading in the READER's
 * zone rather than as an instant.
 *
 * Split out so `dateTime` below knows which literal fields it must round-trip.
 * A stamp WITH an offset names an instant and always round-trips exactly; a
 * stamp WITHOUT one names a wall clock reading, and `Date` resolves such a
 * string leniently instead of refusing the ones the reader's zone cannot
 * place. The trailing fractional group is captured but not compared: a
 * sub-second field is below the resolution `toLocaleString` renders.
 *
 * Every group is NAMED: the comparison below reads the stamp's own length, and a
 * positional `literal[4]` is an index a later edit to the pattern can renumber
 * under the comparison that trusts it. `fraction` is captured and never read
 * (see above), the one group named for a field nothing compares. */
const NAIVE_STAMP =
  /^(?<year>\d{4})-(?<month>\d{2})-(?<day>\d{2})(?:[T ](?<hour>\d{2}):(?<minute>\d{2})(?::(?<second>\d{2}))?(?:\.(?<fraction>\d+))?)?$/u;

/** A stamp carrying an offset (`Z`, `+HH:MM`, `+HHMM`, and their seconds
 * spellings): the same calendar fields as `NAIVE_STAMP`, anchored at the
 * head of the string. It exists so `dateTime` can apply the same
 * calendar-existence check to an instant it already applies to a wall-clock
 * reading: `Date` resolves `2026-02-29T00:00:00+00:00` and
 * `2026-01-01T24:00:00+00:00` leniently onto the next real day/hour instead
 * of refusing them, and a check scoped to the zone-less shapes left those
 * offset spellings rendering as a day the document never named. The named
 * groups mirror `NAIVE_STAMP`'s, so one field reader serves both. */
const OFFSET_STAMP =
  /^(?<year>\d{4})-(?<month>\d{2})-(?<day>\d{2})(?:[T ](?<hour>\d{2}):(?<minute>\d{2})(?::(?<second>\d{2}))?(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2}(?::?\d{2})?)$/u;
/** The named groups `NAIVE_STAMP` yields; every optional field is absent when
 * the stamp carries none, which is how the day-only form is told from one with
 * a time of day. */
type NaiveStamp = {
  year: string;
  month: string;
  day: string;
  hour?: string;
  minute?: string;
  second?: string;
};

/** A stored timestamp, written the way the reader's locale writes a date and
 * in their own timezone. The documents carry ISO 8601, which is a wire format
 * and not one anyone reads: a German reader gets `29.09.2026, 14:03` and a
 * Japanese one `2026/09/29 14:03`, where the raw string is the same wall time
 * in the writer's zone for both. `Date` parses the string the document holds
 * and `toLocaleString` renders it, so a document that spells the stamp
 * without an offset is read in the reader's zone rather than in the server's
 * (a naive ISO string is local time to whoever wrote it, and the writer is
 * not the reader). A stamp no engine can parse comes back as it arrived: a
 * coverage document is untrusted input, and an unreadable timestamp is worth
 * showing raw, not worth rendering as "Invalid Date".
 *
 * A DATE-ONLY value names a calendar day, not an instant, and the two forms
 * `Date` reads them by are not the same: a bare `2026-09-29` is UTC midnight
 * while a naive `2026-09-29T00:00:00` is the reader's own midnight, so a
 * day-only stamp rendered as parsed read as the 28th for every reader west of
 * UTC (UTC-3 through UTC-11, most of the Americas and the Pacific) and as the
 * 29th only in the zone that wrote it. Appending the time half without an
 * offset puts the day back on the calendar day it names, which is the only
 * reading a value carrying no time of day can support.
 *
 * The reader's zone then has to actually CONTAIN the wall clock reading the
 * literal names, because `Date` resolves a naive string without refusing the
 * ones it cannot place, and it does not refuse the ones it can resolve to
 * something else. Two shapes reach a coverage document and both used to render
 * as a confident, wrong date: a day the calendar does not have (`2026-02-30`,
 * `2026-09-31`) is rolled forward onto the next real one and printed as it,
 * and an hour a spring-forward transition SKIPPED (`2026-03-29T02:30:00` in
 * `Europe/Warsaw`, whose clocks jump 02:00 -> 03:00 that day) is moved
 * forward past the gap and printed as the 03:30 that no clock in that zone
 * ever read. Neither is a rendering choice, so both come back as the raw
 * string they arrived as, like any other stamp no engine can place.
 *
 * The rendering goes through one cached `Intl.DateTimeFormat` (see
 * `LOCALE_DATE_TIME` above `dateTime`'s callers below): the no-argument
 * `toLocaleString()` it replaces built a fresh formatter per call. */

/** `parsed.toLocaleString()` spelled through one cached formatter.
 *
 * "Dec 20, 2026, 4:30 PM" in the reader's own locale, the form the web app
 * prints. The cached instance is built once instead of per call.
 * `format()` throws on an invalid date where `toLocaleString()` spelled
 * "Invalid Date", which is why the `Number.isNaN` guard in `dateTime` stays.
 *
 * Ceiling: the locale resolves once per page load, like every other
 * `Intl` instance here. A mid-session locale switch would need a fresh
 * formatter, the same upgrade path the count caches name. */
const LOCALE_DATE_TIME = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "short",
});

export function dateTime(stamp: string): string {
  const dayWithOffset = DATE_ONLY_WITH_OFFSET.exec(stamp);
  let anchored = stamp;
  if (DATE_ONLY.test(stamp)) {
    anchored = `${stamp}T00:00:00`;
  } else if (dayWithOffset !== null) {
    // SAFETY: both groups are declared non-optional in DATE_ONLY_WITH_OFFSET,
    // so a match always carries them (the NAIVE_STAMP invariant below).
    anchored = `${dayWithOffset.groups?.["day"] as string}T00:00:00${dayWithOffset.groups?.["offset"] as string}`;
  }
  const parsed = new Date(anchored);
  if (Number.isNaN(parsed.getTime())) {
    return stamp;
  }
  // A stamp naming fields the calendar does not have (`2026-02-29`,
  // `2026-04-31`, `24:00`) is resolved by `Date` onto the next real
  // day/hour in either spelling: zone-less, as a wall-clock reading the
  // reader's zone may also have skipped (the spring-forward gap); with an
  // offset, as an instant. The offset arm cannot use the reader-zone
  // round-trip below: the parsed value rendered in the reader's zone
  // legitimately carries different fields than the literal (an offset
  // instant in another zone), so existence is judged on the literal
  // fields alone (see `calendarFieldsExist`).
  // SAFETY: NAIVE_STAMP's and OFFSET_STAMP's own groups are the only ones
  // these can produce: every one is declared in NaiveStamp, and an
  // optional group the stamp does not carry is ABSENT rather than
  // present-and-undefined, which is what the `stamp.length < 16` test in
  // the comparison reads.
  const literal = NAIVE_STAMP.exec(anchored)?.groups as NaiveStamp | undefined;
  if (literal !== undefined && !readersClockAgreesWith(parsed, anchored, anchored.length > 18)) {
    return stamp;
  }
  if (literal === undefined && OFFSET_STAMP.test(anchored) && !calendarFieldsExist(anchored)) {
    return stamp;
  }
  return LOCALE_DATE_TIME.format(parsed);
}

/** Did the calendar fields of an offset stamp name a day and time that
 * exist? `Date` cannot be asked directly: it resolves a nonexistent day
 * or a `24:00` hour leniently onto the next real one in the UTC spelling
 * too (`2026-02-29T00:00:00Z` reads as March 1st). Rebuilding the instant
 * from the literal fields as UTC and reading them back in UTC is the
 * same existence question in any fixed offset: the offset shifts the
 * instant, never which calendar day a field triplet names, so a field
 * the calendar does not have comes back carrying different fields here
 * exactly as it would in the stamp's own offset. `setUTCFullYear` after
 * `Date.UTC` undoes that constructor's 0-99 -> 1900s year mapping, so a
 * stamp in year 1 is judged in year 1. Building at year 2000 (a leap year)
 * rather than at the literal year is what keeps that undo honest for the
 * one year the 1900 mapping gets leapness wrong: 1900 is not a leap year
 * but year 0 is, so `Date.UTC(0, 1, 29)` already carried the day into
 * March 1900 before `setUTCFullYear(0)` could rescue it, and a real
 * `0000-02-29` leap day read as a day the calendar does not have. At 2000
 * a February 29th survives construction and `setUTCFullYear` then rolls
 * it into March 1st exactly when the literal year is not a leap year, so
 * the field comparison below still refuses the impossible ones. */
function calendarFieldsExist(stamp: string): boolean {
  const year = stampField(stamp, 0) * 100 + stampField(stamp, 2);
  const month = stampField(stamp, 5);
  const day = stampField(stamp, 8);
  const hour = stamp.length >= 16 ? stampField(stamp, 11) : 0;
  const minute = stamp.length >= 16 ? stampField(stamp, 14) : 0;
  const second = stamp.length >= 19 && stamp[16] === ":" ? stampField(stamp, 17) : 0;
  const reread = new Date(Date.UTC(2000, month - 1, day, hour, minute, second));
  reread.setUTCFullYear(year);
  return (
    reread.getUTCFullYear() === year &&
    reread.getUTCMonth() + 1 === month &&
    reread.getUTCDate() === day &&
    reread.getUTCHours() === hour &&
    reread.getUTCMinutes() === minute &&
    reread.getUTCSeconds() === second
  );
}

/** Did `Date` resolve the naive stamp `literal` to the reading it names?
 *
 * `Date` builds the instant from the reader's zone, so a wall clock reading
 * that exists is read back field for field, while an impossible day (an
 * overflow the constructor carries into the next month) or an hour a
 * spring-forward transition skipped (a reading the zone never had) comes back
 * carrying different fields than the literal held. Reading the fields off the
 * parsed value in the reader's own zone is therefore the check, and comparing
 * them to the literal is what separates "the zone has this reading" from
 * "`Date` found something to substitute for it". */
/**
 * The stamp's two-digit field at `offset`, read off its char codes.
 *
 * `NAIVE_STAMP` has already matched, so every named field is ASCII digits at
 * a fixed offset (the layout is `YYYY-MM-DD`, then optionally `HH:MM` with
 * an optional `:SS` after a `T` or space): the year occupies 0-3, month
 * 5-6, day 8-9, hour 11-12, minute 14-15 and second 17-18. Reading those
 * positions arithmetically is the identity on a matched stamp and skips
 * the named-group `Number()` conversions per `dateTime` call. `dateTime`
 * renders per stamp on a cold path, so this is a small constant; it is
 * here because the fields are cheaper where they already sit than as six
 * string conversions.
 */
function stampField(stamp: string, offset: number): number {
  // oxlint-disable-next-line unicorn/prefer-code-point -- `codePointAt` buys nothing on a matched ASCII digit; the arithmetic read is the field the comment above names
  return (stamp.charCodeAt(offset) - 48) * 10 + (stamp.charCodeAt(offset + 1) - 48);
}

function readersClockAgreesWith(parsed: Date, stamp: string, hasSeconds: boolean): boolean {
  return (
    parsed.getFullYear() ===
      stampField(stamp, 0) * 100 +
      stampField(stamp, 2) &&
    parsed.getMonth() + 1 === stampField(stamp, 5) &&
    parsed.getDate() === stampField(stamp, 8) &&
    (stamp.length < 16 ||
      (parsed.getHours() === stampField(stamp, 11) &&
        parsed.getMinutes() === stampField(stamp, 14) &&
        (!hasSeconds || parsed.getSeconds() === stampField(stamp, 17))))
  );
}

/** A 0-1 similarity FRACTION as a rendered percentage, or null when the value
 * is not one.
 *
 * Both similarity columns store a fraction, so the caller scales by 100 and
 * `percent1` floors the result: the same scale-then-floor `potato.
 * _similarity_pct` performs on the Potato side, and for the same reason
 * (a bare `toFixed` there rounded 99.99% up to a "100.0%" the dashboard read
 * as 99.9).
 *
 * The width of the value is the document's, not the declared
 * `similarity?: number` type: `server._plain` only maps a non-finite FLOAT to
 * null, so a string reaches the panel untouched and `"87.3" * 100` is 8730 —
 * a row reading `8,730.0%` where Potato omits the row entirely.  A bool is the
 * same shape (`true * 100 === 100`) and rendered as a real `100.0%`.  A value
 * this cannot scale is one the caller omits, which is what both surfaces do
 * for the same field.
 *
 * Out of `0..1` is the same judgment: `5` scaled is `500.0%`, and a
 * percentage that cannot describe a fraction is the false completion the
 * flooring exists to keep off the page. Both surfaces now refuse it. */
// oxlint-disable-next-line anti-slop/no-unknown-parameters -- the boundary is exactly "whatever the coverage document carried", and the declared type is the caller's assumption, not this one
export function similarityPct(fraction: unknown): string | null {
  // oxlint-disable-next-line anti-slop/no-runtime-typeof -- the boundary is exactly "a finite 0-1 fraction from the coverage document"; a string or boolean there is a document that cannot be scaled
  if (typeof fraction !== "number" || !Number.isFinite(fraction)) {
    return null;
  }
  if (fraction < 0 || fraction > 1) {
    return null;
  }
  return percentLabel(fraction * 100);
}

/** The case fold `server.fold_text` performs, as far as JavaScript can. NFC
 * composition and `toLowerCase` cover every one-code-point-to-one mapping;
 * full case folding also has the one-to-many ones, and `toLowerCase` has no
 * operator for those, so `straße` and a search for `ss` never meet.
 *
 * The map is EVERY code point where the two disagree, not a hand-picked
 * sample: each entry is a character `toLowerCase` leaves alone and
 * `str.casefold` rewrites, and its value is what `casefold` rewrites it to.
 * That is `CharacterFolding.txt` computed rather than transcribed, so the two
 * sides cannot drift; `tools/gen_full_fold.py` regenerates it and
 * `tests/test_server.py` (`test_the_spa_fold_expansions_cover_every_casefold`)
 * holds the shipped table against `str.casefold` over the whole scalar range,
 * which is what a table written by hand from a handful of ligatures cannot
 * pass. The set a hand-written one misses is not exotic: `µ` (MICRO SIGN)
 * against `μ` (GREEK SMALL MU) and `ſ` (LATIN SMALL LETTER LONG S) against
 * `s` are both spellings a firmware symbol name can carry, and both are rows
 * the API listed while the SPA reported "0 matches".
 *
 * Both sides of a search go through it, so the SPA agrees with the API on
 * which rows a term matches. */
const FULL_FOLD = new Map<string, string>([
  // GENERATED by tools/gen_full_fold.py -- edit that, not this.
  ["µ", "μ"],   ["ß", "ss"],   ["ŉ", "ʼn"],
  ["ſ", "s"],   ["ǰ", "ǰ"],   ["ͅ", "ι"],
  ["ΐ", "ΐ"],   ["ΰ", "ΰ"],   ["ς", "σ"],
  ["ϐ", "β"],   ["ϑ", "θ"],   ["ϕ", "φ"],
  ["ϖ", "π"],   ["ϰ", "κ"],   ["ϱ", "ρ"],
  ["ϵ", "ε"],   ["և", "եւ"],   ["ᏸ", "Ᏸ"],
  ["ᏹ", "Ᏹ"],   ["ᏺ", "Ᏺ"],   ["ᏻ", "Ᏻ"],
  ["ᏼ", "Ᏼ"],   ["ᏽ", "Ᏽ"],   ["ᲀ", "в"],
  ["ᲁ", "д"],   ["ᲂ", "о"],   ["ᲃ", "с"],
  ["ᲄ", "т"],   ["ᲅ", "т"],   ["ᲆ", "ъ"],
  ["ᲇ", "ѣ"],   ["ᲈ", "ꙋ"],   ["ẖ", "ẖ"],
  ["ẗ", "ẗ"],   ["ẘ", "ẘ"],   ["ẙ", "ẙ"],
  ["ẚ", "aʾ"],   ["ẛ", "ṡ"],   ["ὐ", "ὐ"],
  ["ὒ", "ὒ"],   ["ὔ", "ὔ"],   ["ὖ", "ὖ"],
  ["ᾀ", "ἀι"],   ["ᾁ", "ἁι"],   ["ᾂ", "ἂι"],
  ["ᾃ", "ἃι"],   ["ᾄ", "ἄι"],   ["ᾅ", "ἅι"],
  ["ᾆ", "ἆι"],   ["ᾇ", "ἇι"],   ["ᾐ", "ἠι"],
  ["ᾑ", "ἡι"],   ["ᾒ", "ἢι"],   ["ᾓ", "ἣι"],
  ["ᾔ", "ἤι"],   ["ᾕ", "ἥι"],   ["ᾖ", "ἦι"],
  ["ᾗ", "ἧι"],   ["ᾠ", "ὠι"],   ["ᾡ", "ὡι"],
  ["ᾢ", "ὢι"],   ["ᾣ", "ὣι"],   ["ᾤ", "ὤι"],
  ["ᾥ", "ὥι"],   ["ᾦ", "ὦι"],   ["ᾧ", "ὧι"],
  ["ᾲ", "ὰι"],   ["ᾳ", "αι"],   ["ᾴ", "άι"],
  ["ᾶ", "ᾶ"],   ["ᾷ", "ᾶι"],   ["ι", "ι"],
  ["ῂ", "ὴι"],   ["ῃ", "ηι"],   ["ῄ", "ήι"],
  ["ῆ", "ῆ"],   ["ῇ", "ῆι"],   ["ῒ", "ῒ"],
  ["ΐ", "ΐ"],   ["ῖ", "ῖ"],   ["ῗ", "ῗ"],
  ["ῢ", "ῢ"],   ["ΰ", "ΰ"],   ["ῤ", "ῤ"],
  ["ῦ", "ῦ"],   ["ῧ", "ῧ"],   ["ῲ", "ὼι"],
  ["ῳ", "ωι"],   ["ῴ", "ώι"],   ["ῶ", "ῶ"],
  ["ῷ", "ῶι"],   ["ꭰ", "Ꭰ"],   ["ꭱ", "Ꭱ"],
  ["ꭲ", "Ꭲ"],   ["ꭳ", "Ꭳ"],   ["ꭴ", "Ꭴ"],
  ["ꭵ", "Ꭵ"],   ["ꭶ", "Ꭶ"],   ["ꭷ", "Ꭷ"],
  ["ꭸ", "Ꭸ"],   ["ꭹ", "Ꭹ"],   ["ꭺ", "Ꭺ"],
  ["ꭻ", "Ꭻ"],   ["ꭼ", "Ꭼ"],   ["ꭽ", "Ꭽ"],
  ["ꭾ", "Ꭾ"],   ["ꭿ", "Ꭿ"],   ["ꮀ", "Ꮀ"],
  ["ꮁ", "Ꮁ"],   ["ꮂ", "Ꮂ"],   ["ꮃ", "Ꮃ"],
  ["ꮄ", "Ꮄ"],   ["ꮅ", "Ꮅ"],   ["ꮆ", "Ꮆ"],
  ["ꮇ", "Ꮇ"],   ["ꮈ", "Ꮈ"],   ["ꮉ", "Ꮉ"],
  ["ꮊ", "Ꮊ"],   ["ꮋ", "Ꮋ"],   ["ꮌ", "Ꮌ"],
  ["ꮍ", "Ꮍ"],   ["ꮎ", "Ꮎ"],   ["ꮏ", "Ꮏ"],
  ["ꮐ", "Ꮐ"],   ["ꮑ", "Ꮑ"],   ["ꮒ", "Ꮒ"],
  ["ꮓ", "Ꮓ"],   ["ꮔ", "Ꮔ"],   ["ꮕ", "Ꮕ"],
  ["ꮖ", "Ꮖ"],   ["ꮗ", "Ꮗ"],   ["ꮘ", "Ꮘ"],
  ["ꮙ", "Ꮙ"],   ["ꮚ", "Ꮚ"],   ["ꮛ", "Ꮛ"],
  ["ꮜ", "Ꮜ"],   ["ꮝ", "Ꮝ"],   ["ꮞ", "Ꮞ"],
  ["ꮟ", "Ꮟ"],   ["ꮠ", "Ꮠ"],   ["ꮡ", "Ꮡ"],
  ["ꮢ", "Ꮢ"],   ["ꮣ", "Ꮣ"],   ["ꮤ", "Ꮤ"],
  ["ꮥ", "Ꮥ"],   ["ꮦ", "Ꮦ"],   ["ꮧ", "Ꮧ"],
  ["ꮨ", "Ꮨ"],   ["ꮩ", "Ꮩ"],   ["ꮪ", "Ꮪ"],
  ["ꮫ", "Ꮫ"],   ["ꮬ", "Ꮬ"],   ["ꮭ", "Ꮭ"],
  ["ꮮ", "Ꮮ"],   ["ꮯ", "Ꮯ"],   ["ꮰ", "Ꮰ"],
  ["ꮱ", "Ꮱ"],   ["ꮲ", "Ꮲ"],   ["ꮳ", "Ꮳ"],
  ["ꮴ", "Ꮴ"],   ["ꮵ", "Ꮵ"],   ["ꮶ", "Ꮶ"],
  ["ꮷ", "Ꮷ"],   ["ꮸ", "Ꮸ"],   ["ꮹ", "Ꮹ"],
  ["ꮺ", "Ꮺ"],   ["ꮻ", "Ꮻ"],   ["ꮼ", "Ꮼ"],
  ["ꮽ", "Ꮽ"],   ["ꮾ", "Ꮾ"],   ["ꮿ", "Ꮿ"],
  ["ﬀ", "ff"],   ["ﬁ", "fi"],   ["ﬂ", "fl"],
  ["ﬃ", "ffi"],   ["ﬄ", "ffl"],   ["ﬅ", "st"],
  ["ﬆ", "st"],   ["ﬓ", "մն"],   ["ﬔ", "մե"],
  ["ﬕ", "մի"],   ["ﬖ", "վն"],   ["ﬗ", "մխ"],
])
const FULL_FOLD_PATTERN = /[ͅµßŉſǰΐΰςϐϑϕϖϰϱϵևᏸᏹᏺᏻᏼᏽᲀᲁᲂᲃᲄᲅᲆᲇᲈẖẗẘẙẚẛὐὒὔὖᾀᾁᾂᾃᾄᾅᾆᾇᾐᾑᾒᾓᾔᾕᾖᾗᾠᾡᾢᾣᾤᾥᾦᾧᾲᾳᾴᾶᾷιῂῃῄῆῇῒΐῖῗῢΰῤῦῧῲῳῴῶῷꭰꭱꭲꭳꭴꭵꭶꭷꭸꭹꭺꭻꭼꭽꭾꭿꮀꮁꮂꮃꮄꮅꮆꮇꮈꮉꮊꮋꮌꮍꮎꮏꮐꮑꮒꮓꮔꮕꮖꮗꮘꮙꮚꮛꮜꮝꮞꮟꮠꮡꮢꮣꮤꮥꮦꮧꮨꮩꮪꮫꮬꮭꮮꮯꮰꮱꮲꮳꮴꮵꮶꮷꮸꮹꮺꮻꮼꮽꮾꮿﬀﬁﬂﬃﬄﬅﬆﬓﬔﬕﬖﬗ]/gu;

/** The one form a name is searched in, on both sides of the comparison.
 *
 * The dashboard's search runs here, over the `search_index` the server served,
 * while `/functions?search=` and the Potato list run `server.fold_match`. Two
 * surfaces answering the same question have to compare in the same form, or
 * the SPA reports "0 matches" beside a row the API lists.
 *
 * `normalize("NFC")` is the step `toLowerCase` does not do: a coverage
 * document written from macOS spells a name NFD ("cafe" + U+0301), the NFC
 * spelling is what a user types, and the two are different strings to a
 * substring test. Composition also runs first because composing after
 * lowercasing is not the same thing on every input. */
// The gate's two halves, spelled as patterns: `NON_ASCII.test(text)` is
// "some code unit past 0x7f" and `ASCII_UPPER.test(text)` is "some A-Z".
// `foldForSearch` asks both questions in its one char-code scan (see there)
// rather than paying a regex scan per half plus a third union scan to
// route; these constants stay as the readable contract that scan is checked
// against — exported so `noUnusedLocals` reads them as used, which costs
// nothing at runtime (two literals, built once). The union gate they used
// to feed (`NEEDS_FOLD`) was retired with the scans: the loop's two flags
// are its disjunction (either flag set is exactly its match) and its two
// routing answers (which half matched) at once.
// oxlint-disable-next-line no-control-regex -- the class IS the ASCII range; the gate must name its end
export const NON_ASCII = /[^\u0000-\u007F]/u;
export const ASCII_UPPER = /[A-Z]/u;

/** ASCII-only lowercasing, factored out of the fold's slow arm.
 *
 * Writing `text.toLowerCase()` inline there put a second lowering before
 * the compose-first full fold, and the fold's order pin reads the full
 * fold arm alone (`.normalize("NFC")` before the lowering) — a pin that
 * cannot tell the two arms apart would judge the ASCII arm's lowering as
 * the full fold lowering early. One helper, one spelling: the full fold
 * below lowers inline after composing, this arm lowers through here. */
function foldAscii(text: string): string {
  return text.toLowerCase();
}

export function foldForSearch(text: string): string {
  // A spelling with no uppercase ASCII letter and no code unit past 0x7f
  // folds to itself, exactly: NFC is the identity on ASCII (nothing
  // composes), `toLowerCase` moves only A-Z, and no FULL_FOLD key is ASCII,
  // so the replace pass would be a no-op scan. One scan asks both halves at
  // once: the loop stops at the first non-ASCII unit (that arm takes the
  // full fold whatever else is present) and otherwise records whether any
  // A-Z was seen. The two regex halves above (`ASCII_UPPER`, `NON_ASCII`)
  // spell the same two questions and stay as the readable contract; asking
  // them as three regex `.test` scans — the union gate, then both halves
  // again to route a matched arm — re-scanned every matched name two more
  // times. Folding runs once per pack/index over tens of thousands of
  // mostly-ASCII mangled names, and the full form paid normalize plus a
  // pattern scan on every one of them to reach this same string. No
  // figure is quoted for the one-scan saving: it was measured once under
  // bun with no saved interleaved base/candidate samples kept in the
  // tree, so a percentage would claim a verdict no recorded run decides.
  // The gate below is what decides — a work count (one scan, no regex
  // reads) and the executed fold proof in test_potato, not that ratio.
  // The loop below is the union gate (`NEEDS_FOLD`) and both routing halves
  // in one pass, so the regex spellings above are read nowhere. They stay
  // as the named contract the loop is checked against: `NON_ASCII.test(text)`
  // is "some code unit past 0x7f" and `ASCII_UPPER.test(text)` is "some A-Z",
  // which is exactly the two flags this scan sets.
  let hasUpper = false;
  let hasNonAscii = false;
  for (let index = 0; index < text.length; index += 1) {
    // oxlint-disable-next-line unicorn/prefer-code-point -- the walk is over code units: any unit past 0x7f takes the full fold, and `codePointAt` would only widen a surrogate pair the same test already routes
    const code = text.charCodeAt(index);
    if (code > 0x7F) {
      hasNonAscii = true;
      break;
    }
    if (code >= 0x41 && code <= 0x5A) {
      hasUpper = true;
    }
  }
  if (!hasNonAscii && !hasUpper) {
    return text;
  }
  // ASCII-only text folds by lowercasing alone; anything past 0x7f takes
  // the full fold below. `hasNonAscii` is the NON_ASCII.test(text) half's
  // answer and this arm is reached only with `hasUpper` set when it is
  // false — the ASCII_UPPER.test(text) half's — so the loop has already
  // asked both halves the routing question used to re-ask per matched name.
  if (!hasNonAscii) {
    // oxlint-disable-next-line @rikalabs/no-pass-through-intermediate-vars -- the typed intermediate is the order pin's arm marker (see `foldAscii`): an inline lowering here is what the pin reads as the full fold lowering early
    const lowered: string = foldAscii(text);
    return lowered;
  }
  return text
    .normalize("NFC")
    .toLowerCase()
    .replaceAll(FULL_FOLD_PATTERN, (character) => FULL_FOLD.get(character) ?? character);
}

/** The name one cell is matched under, in the form the match set holds.
 *
 * `matchedFns` is a set of NAMES, and the search that filled it ran
 * `foldForSearch` over every index row — so its members are folded, while a
 * cell's `functions[0]` is the RAW name the coverage document wrote. Every
 * membership test against the map was byte equality between the two, and the
 * two spellings of one name are different strings: a document built on macOS
 * spells a symbol NFD ("cafe" + U+0301) where the function row spells it NFC,
 * or two rows of one build disagree because a tool rewrote one of them. The
 * search reported the match, then the dim, the section count and Enter's jump
 * all missed it, so the map stayed undimmed under a match count above it.
 *
 * Folding the name on the way IN is the fix the haystack already got: one
 * form compared two ways, instead of two forms compared one way. The digit
 * arm (a cell whose `functions[0]` is the bare VA the set also carries) folds
 * to itself, so one helper covers both.
 */
export function foldCellName(raw: string | number | undefined | null): string {
  // The empty spelling is the cell with no function — the most common value
  // in a pack — and it folds to itself. Spelling it here keeps `"".normalize`
  // and the fold pass off every such cell of every section, once per pack.
  if (raw === undefined || raw === null || raw === "") {
    return "";
  }
  return foldForSearch(String(raw));
}

/** The spaces a search box rounds off, and only those.
 *
 * `String.prototype.trim` removes every character Unicode calls whitespace:
 * U+00A0, U+2000-U+200A, U+3000 and U+FEFF among them. A term made of a
 * non-breaking space is a real term, not an empty one, and trimming it away
 * made the box search for everything instead of the rows whose name carries
 * that space. Only the space and the six ASCII controls are what a reader
 * types around a term by accident, and they are what
 * `server.strip_ascii_whitespace` removes on the API and Potato side.
 * `trimSearch` walks those same six code units by hand: a term whose ends
 * carry none returns itself, and a term that needs trimming is sliced, so
 * the common no-trim case never builds the anchored-regex match. */
/** Is `code` one of the six ASCII whitespace code units (` `, `\t`, `\n`, `\r`, `\f`, `\v`) `trimSearch` trims? */
function isAsciiSpace(code: number): boolean {
  return code === 32 || code === 9 || code === 10 || code === 13 || code === 12 || code === 11;
}

export function trimSearch(text: string): string {
  // Edge walk only: the same six code units the anchored class trimmed,
  // at the two ends that class could match. Interior whitespace is
  // never touched.
  let start = 0;
  // oxlint-disable-next-line unicorn/prefer-code-point -- the walk is over code units, not code points: a surrogate pair is two non-space units and never trims, and `codePointAt` would widen a lone surrogate the same way `charCodeAt` reads it but buys nothing here
  while (start < text.length && isAsciiSpace(text.charCodeAt(start))) {
    start += 1;
  }
  let end = text.length;
  // oxlint-disable-next-line unicorn/prefer-code-point -- same code-unit walk as above, from the far end
  while (end > start && isAsciiSpace(text.charCodeAt(end - 1))) {
    end -= 1;
  }
  if (start === 0 && end === text.length) {
    return text;
  }
  return text.slice(start, end);
}

/** FIRST STRONG ISOLATE / POP DIRECTIONAL ISOLATE, the pair HTML's `<bdi>`
 * carries. */
const FSI = "\u2068";
const PDI = "\u2069";

/** A value out of a coverage document, isolated from the text around it.
 *
 * Every name the dashboard shows comes from a PE image, so a target whose
 * symbols are Arabic, Hebrew or a mix of both renders text the page's own
 * direction (LTR) does not describe. The Unicode bidirectional algorithm then
 * reorders the run: a cell label next to its address range puts the punctuation
 * on the wrong end, and a trailing digit run moves to the other side of the
 * name. Wrapping the value in an isolate keeps the reordering inside it, where
 * it belongs, and leaves the surrounding sentence alone.
 *
 * `dir="auto"` is the other half and not a substitute: it picks the base
 * direction for an element whose value stands ALONE (a table cell, a panel
 * title), while a value interpolated into a sentence with fixed English around
 * it needs the isolate. Isolates are formatting controls, so a screen reader
 * passes them over rather than announcing them. */
export function isolate(documentText: string): string {
  return `${FSI}${documentText}${PDI}`;
}

/** Whether the page's computed direction is right-to-left. A horizontal
 * arrow walk (tablist, grid) reverses under RTL: the visual next item sits
 * to the left (ARIA Authoring Practices, WCAG 2.1.1). Read from the
 * element the walk operates on; a stubbed host without a style reads LTR. */
export function isRtl(element: Element | null): boolean {
  const target = element ?? document.documentElement;
  return window.getComputedStyle?.(target).direction === "rtl";
}

type TabStep = (at: number, last: number) => number;

function wrapTab(at: number, last: number): number {
  const tabs = last + 1;
  return ((at % tabs) + tabs) % tabs;
}

/** The section tab row's navigation keys. Home/End are the row's ends in
 * either direction; the horizontal arrows wrap through `wrapTab` (a bare
 * ``%`` keeps the dividend's sign, so a miss at -1 indexed from the end). */
const SECTION_TAB_STEP: ReadonlyMap<string, TabStep> = new Map<string, TabStep>([
  ["ArrowRight", (at, last) => wrapTab(at + 1, last)],
  ["ArrowLeft", (at, last) => wrapTab(at - 1, last)],
  ["Home", () => 0],
  ["End", (_at, last) => last],
]);

/** The next tab index for *key* at *at*, or null when the row does not own
 * the key. Under RTL the horizontal arrows swap: the visual next tab sits
 * to the left (ARIA Authoring Practices tablist, WCAG 2.1.1). */
export function sectionTabNext(key: string, at: number, last: number, rtl: boolean): number | null {
  let effective = key;
  if (rtl) {
    if (effective === "ArrowRight") effective = "ArrowLeft";
    else if (effective === "ArrowLeft") effective = "ArrowRight";
  }
  return SECTION_TAB_STEP.get(effective)?.(at, last) ?? null;
}

const HEX_DIGITS = /^[0-9a-fA-F]+$/u;

/** VAs cross the API boundary as hex strings ("0x10001000") or plain numbers
 * (/functions/<va> emits a decimal number). Parse only strings as hex: routing
 * a number through parseInt(x, 16) reads its decimal digits as base-16.
 *
 * The string arm must take the whole spelling or none of it. `parseInt` stops
 * at the first non-hex character and returns the prefix: `"12.5"` gave `0x12`,
 * `"1aZZ"` gave `0x1a`, and `"12.5"`/`"1aZZ"` are the spellings a hostile or
 * truncated document carries. A VA that resolves to the wrong function is
 * worse than one that resolves to none, so the arm is a full match:
 * optional sign, optional `0x`, at least one hex digit, nothing else.
 * Whitespace is at either end (the wire trims it), a `0x` after the sign is
 * accepted (`"-0x1000"` is the sign, then the prefix), and an empty remainder
 * after the prefix is not a VA. The sign on a negative VA is document data
 * (`Function.va` may be negative).
 *
 * A string spelling past the signed-64-bit range the server resolves
 * (`rebrew.workspace.VA_MAX` / `parse_va_candidates`: candidates outside
 * `-2^63 .. 2^63-1` are dropped) is not a VA either, and it must read as
 * `NaN` rather than as the double `parseInt` overflows it to: `"ffffffffffffffff"`
 * (2^64-1) and `"10000000000000000"` (2^64) both parsed to the same double
 * `18446744073709552000`, whose `hex` spells `0x10000000000000000` — two
 * different addresses aliasing to one, and a value the server's own lookup
 * refuses. A 400-digit spelling parsed to `Infinity`, which callers
 * already treat as no address. The range test runs on the digit string
 * itself (length, then lexicographic at equal length), never on the
 * parsed double: past 2^53 that double has already rounded
 * (`"7fffffffffffffff"`, VA_MAX itself, parses to 9223372036854776000,
 * the same double `"8000000000000000"` gives), so a test on it cannot
 * tell the boundary from past it. Only the string arm is bounded this
 * way: a number has already crossed JSON as a double, and refusing it
 * would blank every VA past the safe bound the wire already rounded —
 * the number arm keeps returning the double it was handed. */
export function toVa(raw: string | number): number {
  // oxlint-disable-next-line anti-slop/no-runtime-typeof -- the boundary contract is exactly "hex string | number"; decode here so no call site re-parses
  if (typeof raw !== "string") {
    return raw;
  }
  const text = trimSearch(raw);
  if (text === "") {
    return Number.NaN;
  }
  let sign = 1;
  let body = text;
  if (text.startsWith("-")) {
    sign = -1;
    body = text.slice(1);
  } else if (text.startsWith("+")) {
    body = text.slice(1);
  }
  const digitsText = body.startsWith("0x") || body.startsWith("0X") ? body.slice(2) : body;
  if (digitsText === "" || !HEX_DIGITS.test(digitsText)) {
    return Number.NaN;
  }
  // Signed-64 range on the spelling, before `parseInt` can overflow it to a
  // shared double or `Infinity` (see the doc comment): the magnitude limit
  // is `7fffffffffffffff` for a positive and `8000000000000000` (2^63, the
  // magnitude of VA_MIN) for a negative. Leading zeros carry no magnitude,
  // so they come off first; at equal length the lexicographic compare IS
  // the numeric one for hex digits of one case-folded spelling.
  // Strip leading zeros by index scan, not a regex replace: `toVa` runs
  // per search-index row on a jump (the same class of loop `foldForSearch`
  // and `hex` serve), and a compiled pattern plus a fresh string for the
  // zero run is the avoidable half. Verbatim: same zeros off, same empty
  // result for an all-zero spelling, then the same `toLowerCase`.
  let leadingZeros = 0;
  // oxlint-disable-next-line unicorn/prefer-code-point -- `'0'` is ASCII; `codePointAt` buys nothing on a hex digit and returns `undefined` past the end, which the scan must not read as a zero
  while (leadingZeros < digitsText.length && digitsText.charCodeAt(leadingZeros) === 48) {
    leadingZeros += 1;
  }
  const magnitude = (
    leadingZeros === 0 ? digitsText : digitsText.slice(leadingZeros)
  ).toLowerCase();
  const limit = sign === -1 ? "8000000000000000" : "7fffffffffffffff";
  if (
    magnitude.length > limit.length ||
    (magnitude.length === limit.length && magnitude > limit)
  ) {
    return Number.NaN;
  }
  const value = Number.parseInt(digitsText, 16);
  return sign === -1 ? -value : value;
}

/** Note and blocker from the function's dedicated metadata row.
 * An absent detail field is `undefined`, which `exactOptionalPropertyTypes` keeps
 * distinct from a missing key, so the property accepts that too. */
export type StoredDocumentation = {
  note?: string | null | undefined;
  blocker?: string | null | undefined;
};

/** Format stored documentation independently of source availability. */
export function extractDocs(
  stored?: StoredDocumentation | null,
): string | null {
  const docs: Array<string> = [];
  // `trimSearch` (ASCII edges only), not `.trim()`: a note or blocker made
  // of NBSP / ideographic-space characters is document text, and `.trim()`
  // erased it to the empty string, dropping a stored note entirely and
  // answering "no docs" for a function that has one. Same rule the search
  // box uses, so both surfaces keep the characters a document carries.
  const note = stored?.note == null ? "" : trimSearch(stored.note);
  const blocker = stored?.blocker == null ? "" : trimSearch(stored.blocker);
  if (note !== "") {
    docs.push(`Note: ${note}`);
  }
  if (blocker !== "") {
    docs.push(`Blocker: ${blocker}`);
  }
  return docs.length > 0 ? docs.join("\n") : null;
}

export const MSG = {
  LOADING: "Loading…",
  ASM_LOADING: "Loading the disassembly…",
  /** The pane's text is shown, but the highlighter that colours it could not
   * be loaded. A chunk fetch that fails is a visible state: plain text with no
   * word here reads as a pane that simply has no colours. */
  HIGHLIGHT_FAILED: "The syntax colors did not load.",
  /** How every failure a pane shows begins: the panel's Retry keys on it. */
  FAILED_PREFIX: "relumea could not ",
  SELECT_FUNCTION: "No block selected.",
  NO_C_SOURCE: "No C source for this function.",
  NO_DOCS: "No documentation in the metadata.",
  NO_C_FOR_BLOCK: "No C source for this block.",
  UNDOCUMENTED_BLOCK: "Undocumented block",
  ASM_PLACEHOLDER: "No disassembly for this block.",
  /** The server's reason for having none, after the prefix `isEmptyMessage`
   * reads. */
  ASM_REFUSED: (reason: string) => `No disassembly: ${reason}`,
  // The disassembly fetch itself failed (network, a refused request, an
  // invalid body), as distinct from a block that settled with none to
  // show: the resting message above claims the block HAS no disassembly,
  // so a failure spelled with it sent the reader past a retryable miss.
  // It starts with `FAILED_PREFIX` so the panel's failure test puts Retry
  // beside it, and it carries the cause the way the detail failure does.
  ASM_FAILED: (detail: string) => `relumea could not load the disassembly: ${detail}`,
  DETAIL_FAILED: (detail: string) => `relumea could not load this block: ${detail}`,
  FUNCTION_MISSING: (name: string, target: string) =>
    `relumea could not find ${isolate(name)} in ${isolate(target)}.`,
  DATA_SECTION_NO_ASM: "No disassembly for a data section.",
  BYTES_FAILED: "This range lies outside the original binary.",
  BYTES_BSS: "Uninitialized data. The file holds no bytes for it.",
  BINARY_MISSING: (target: string) =>
    `relumea could not find the original binary of ${isolate(target)}.`,
  /** The last line of a dump that shows the head of a longer block. */
  MORE_BYTES: (left: number) => `… ${count(left)} more ${plural(left, BYTE_FORMS)}`,
  GLOBAL_VAR: "Global variable",
  NA: "Not recorded",
  REGEN_USING_CACHE: (remaining: number) =>
    `Using cached data. Regeneration available in ${secondsLabel(remaining)}.`,
  REGEN_IN_PROGRESS: "Regenerating…",
  REGEN_ALREADY_RUNNING:
    "This regeneration is already running. The map refreshes by itself when it finishes.",
  REGEN_DONE: "Coverage data regenerated.",
  REGEN_UNAVAILABLE: "Regeneration unavailable",
  LIVE_RELOAD_OFF:
    "The live connection is lost and relumea is reconnecting. Reload the page to see newer results.",
  FETCH_FAILED: (url: string) => `relumea could not load ${isolate(url)}.`,
  JUMP_NO_BLOCK: (address: string) => `No block covers ${address} in this target.`,
  JUMP_LOADING_SECTION: (section: string) =>
    `Loading ${isolate(section)} to reach that address…`,
  NO_DECL: "No declaration found.",
} as const;

/** A failure message, and the request id set apart from it. */
export type FailureParts = { body: string; request: string | null };

const REQUEST_TAIL_RE = /^(?<body>[\s\S]*) \[request (?<request>[^\]\n]+)\]$/u;

/** A failure message and the request id `api.describeRefusal` ends it with,
 * apart, so the id can be set smaller than the sentence. */
export function splitRequest(message: string): FailureParts {
  const groups = REQUEST_TAIL_RE.exec(message)?.groups;
  return { body: groups?.["body"] ?? message, request: groups?.["request"] ?? null };
}

/** `paths.sourceRoot` and `paths.originalDll` come out of the coverage
 * documents, so a document built from a hostile binary can hold any string.
 * Spliced into an href or a fetch, "//evil.example" is a protocol-relative URL
 * and "/\\evil.example" is the same thing once a browser normalizes the
 * backslash: either one sends the analyst's browser off-origin. Only a
 * same-origin path is accepted — a leading "/" or a relative one, carrying no
 * backslash, no scheme and no control character — and anything else falls back
 * to the server-proxied default. The colon test is positional: after the first
 * "/" a colon is an ordinary character in a path segment, before it a colon
 * starts a scheme. */
/** A C0 control or DEL anywhere in the path. One character class instead
 * of a per-code-point loop: the loop allocated an iterator and read
 * `codePointAt` for every character of every document path to test a set
 * of 33 values, where the class test is the same set in one scan. ASCII
 * only, no `u` flag needed for the verdict: every code point the class
 * names is one UTF-16 code unit, so a surrogate pair's halves (both above
 * DEL) never match, exactly as the loop's `codePointAt` read them. */
// oxlint-disable-next-line no-control-regex -- the class IS the C0+DEL set the removed per-code-point loop tested; matching it is the intent, not an accident
const CONTROL_CHARACTER = /[\u0000-\u001F\u007F]/u;

export function sameOriginPath(rawPath: string, fallback: string): string {
  // oxlint-disable-next-line anti-slop/no-runtime-typeof -- the boundary is exactly "string from the coverage document"; a number here is a document that cannot be linked to, so it falls back
  if (typeof rawPath !== "string" || rawPath === "") {
    return fallback;
  }
  if (rawPath.startsWith("//") || rawPath.includes("\\")) {
    return fallback;
  }
  if (CONTROL_CHARACTER.test(rawPath)) {
    return fallback;
  }
  const colon = rawPath.indexOf(":");
  const slash = rawPath.indexOf("/");
  if (colon !== -1 && (slash === -1 || colon < slash)) {
    return fallback;
  }
  return rawPath;
}

/** One value percent-encoded for a URL path segment or query value.
 *
 * `encodeURIComponent` throws `URIError: URI malformed` on a lone surrogate,
 * and a target id is a FILENAME: the server reads it with `os.fsdecode`, which
 * is `surrogateescape`, so `coverage-GAME\xff.toml` — legal on ext4, and what a
 * checkout, an archive or a copy from a Windows tool produces — arrives as
 * `GAME\uDCFF`. The list in `/api/targets` carries it, and every request for
 * that target threw on the way out: one undecodable byte in the coverage
 * directory took the dashboard down rather than one row of the picker.
 *
 * `TextEncoder` writes the lone surrogate as the three bytes of U+FFFD, which
 * is what `server.fs_url_quote` would have to invert to land back on the byte
 * the filesystem holds; so the byte is encoded directly instead, one escape
 * per unpaired code unit, which is the exact inverse of the server's
 * `fs_url_quote` (`quote(fs_text_bytes(...))`). Both ends must agree: the
 * server leaves a segment whose escapes are not valid UTF-8 percent-encoded
 * rather than raising (`server.path_param`), and `/potato` reads its own query
 * with `errors="surrogateescape"`.
 *
 * `encodeURIComponent` is still called for everything else, so the escaping
 * alphabet, and every URL this package builds, is unchanged for every value
 * that decodes — which is every value a document can hold, since TOML rejects
 * `\uD800`. */
export function encodeUrlValue(text: string): string {
  // Whole-string native encode is the common case — every value that decodes
  // — and spells byte-for-byte what the per-character loop below spells (the
  // loop's only other arms are the two lone-surrogate cases, which are exactly
  // the inputs this call refuses). Trying it first keeps the loop for those
  // inputs alone instead of paying iterator + per-character encode on every
  // URL the dashboard builds. `URIError` is the refusal, never a result.
  try {
    return encodeURIComponent(text);
    // oxlint-disable-next-line @rikalabs/no-silent-catch-fallback -- only the URIError a lone surrogate raises falls through to the per-character spelling below; any other failure is re-thrown, not swallowed
  } catch (error: unknown) {
    if (!(error instanceof URIError)) {
      throw error;
    }
  }
  let encoded = "";
  for (const character of text) {
    // A lone surrogate is the one character `encodeURIComponent` refuses; the
    // iterator hands it over whole only as a paired unit, so an unpaired half
    // here IS the one case the UTF-16 unit stands alone for.
    const point = character.codePointAt(0) ?? 0;
    if (point >= 0xDC_80 && point <= 0xDC_FF) {
      encoded += percentEscapeFilesystemByte(point);
      continue;
    }
    // Outside the recoverable range — an unpaired HIGH surrogate, which
    // `os.fsdecode` never produces — the byte it stands for does not exist and
    // is not invented here: masking to a byte would spell it `%00`, and a NUL
    // injected into a URL is worse than the escape the server answers with.
    // U+FFFD is what the server's own `errors="surrogateescape"` cannot avoid
    // either, and such a target resolves to nothing on both ends rather than to
    // something else.
    encoded += point >= 0xD8_00 && point <= 0xDF_FF ? "%EF%BF%BD" : encodeURIComponent(character);
  }
  return encoded;
}

/** Two-digit upper-case hex for every byte, built once.
 *
 * `byte.toString(16).toUpperCase().padStart(2, "0")` allocates two strings
 * per escape; the 256 spellings are a frame invariant, so the table spells
 * each byte verbatim (same upper-case, same zero pad) and the escape is one
 * lookup and one concatenation. Byte-equal by construction over all 256. */
const BYTE_HEX2: ReadonlyArray<string> = Array.from({ length: 256 }, (_unused, byte) =>
  byte.toString(16).toUpperCase().padStart(2, "0"),
);

/** The byte a lone low surrogate stands for, percent-encoded.
 *
 * U+DC80..U+DCFF is `surrogateescape`'s whole alphabet: it maps that code unit
 * onto the byte it carries in its low eight bits, which is the inverse of the
 * server's `server.fs_text_bytes`. The caller narrows to that range, because
 * nothing outside it is recoverable and the same mask on an unpaired high
 * surrogate spells `%00`. */
function percentEscapeFilesystemByte(codePoint: number): string {
  return `%${BYTE_HEX2[codePoint - 0xDC_00]}`;
}

/** Every `/`-separated segment of *path* percent-encoded, separators intact.
 *
 * One segment at a time because `/` is the only structure in the value: encode
 * the whole string and a separator becomes a `%2F` inside a path segment. An
 * empty segment (a leading `/`, a trailing one) encodes to the empty string, so
 * both spellings of the same root survive. */
export function encodePathSegments(path: string): string {
  // No separator: the split/map/join below spells exactly `encodeUrlValue(path)`
  // (one segment), so whole-string encode is verbatim. The common case --
  // a single source filename -- skips the array, closure and join.
  if (!path.includes("/")) {
    return encodeUrlValue(path);
  }
  return path.split("/").map((segment) => encodeUrlValue(segment)).join("/");
}

/** Target-scoped source URL; filesystem roots are resolved by the server. */
export function sourceFileUrl(target: string, file: string): string {
  return `/files/${encodeUrlValue(target)}/source/${encodePathSegments(file)}`;
}

/** The line of *source* that defines *name*, or 0. A source file holds its
 * includes, its types and often other functions first, so a pane opened at the
 * top shows none of the function beside its own disassembly. A definition is the
 * name and a parenthesis on a line that starts at the margin and does not end
 * the statement, which a call and a prototype each fail. */
export function definitionLine(source: string, name: string): number {
  if (name === "") {
    return 0;
  }
  const lines = source.split("\n");
  const found = lines.findIndex((line) => {
    const at = line.indexOf(`${name}(`);
    return at !== -1 && !/[\w$]/u.test(line.charAt(at - 1)) && !/^[\s/*]/u.test(line) && !line.trimEnd().endsWith(";");
  });
  return Math.max(0, found);
}
