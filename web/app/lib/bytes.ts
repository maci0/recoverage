/** The byte panes: the hex dump and the data inspector.
 *
 * `formatBytes` and the `DataInspector` readings both read the original
 * binary, which arrives as an `ArrayBuffer` sliced per selection, so nothing
 * here touches the network or the DOM. The integer readings go through
 * `format.count`, because a `uint32` is ten digits wide and `String` spells
 * those the same for every reader. */

import { count, hex, reading } from "@/lib/format";

export type InspectorItem = { label: string; value: string; fullWidth?: boolean };

/** The ASCII the dump's gutter and the string prefix print as themselves, and
 * what stands in for everything else. Both panes read the same range, so it is
 * named once here rather than spelled twice. */
const PRINTABLE_LOW = 0x20;
const PRINTABLE_HIGH = 0x7E;
const UNPRINTABLE = ".";

function asciiChar(byte: number): string {
  return byte >= PRINTABLE_LOW && byte <= PRINTABLE_HIGH
    ? String.fromCodePoint(byte)
    : UNPRINTABLE;
}

/** Every byte's two-digit hex lane and gutter char, built once.
 * formatBytes is the per-row inner loop of a dump; the old spelling
 * allocated an Array.from array, a closure and two slices per row.
 * Tables make the row fixed lookups plus one string build. */
const HEX_PAIR: Array<string> = Array.from({ length: 256 }, (_, b) =>
  b.toString(16).padStart(2, "0"),
);
const ASCII_GUTTER: Array<string> = Array.from({ length: 256 }, (_, b) => asciiChar(b));
const BLANK_LANE = "  ";

/** Hex digits *address* needs at the dump's floor width: 8 below 2^32, else
 * just enough for the value. Verbatim per-row expression, factored so the
 * row loop can hoist it when every row shares one width.
 *
 * The count is the value's own hex length, not a `log2` ratio: `2^56 - 16`
 * is fourteen digits, but `Math.log2` rounds it up to exactly 56, so
 * `floor(log2) / 4 + 1` counted fifteen and padded a spurious leading
 * zero (`0fffffffffffff0`) where the Python dump spells fourteen. And
 * `2^56` itself is one followed by fourteen zeros (15 digits), where a
 * ceiling of the ratio (`ceil(56 / 4)` is 14) undercounts and `hex` at
 * that width reads an unsafe positive as its low bits -- all zeros -- so
 * a slice at `2^56` or `2^60` printed a gutter of zeros while the Python
 * dump spelled the address in full. Counting the digits the double
 * already spells gets both boundaries right by construction. */
function offsetDigits(address: number): number {
  // A non-finite or non-positive offset has no digit count of its own: the
  // floor width is the arm `hex` takes for such an address itself (`0x` plus
  // zeros), so the gutter keeps the eight-digit column. Spelling the guard
  // keeps the two arms one rule rather than relying on those values falling
  // through the comparison below (or, for `Infinity`, on `"Infinity"` happening
  // to be eight characters long).
  if (!Number.isFinite(address) || address <= 0) {
    return 8;
  }
  return address > 0xFF_FF_FF_FF ? Math.max(8, Math.trunc(address).toString(16).length) : 8;
}

/** *address*'s hex spelling at *digits* digits, computed exactly.
 *
 * `formatBytes` adds each row's index to `baseOffset` in a double, and past
 * 2^53 that addition absorbs the index: at 2^60 the ULP is 256, so
 * `baseOffset + 16` is `baseOffset` itself and every row of a multi-row
 * slice printed the first row's offset (`1000000000000000` three times for a
 * 48-byte slice at `2^60`, where the Python dump's integer offsets advance
 * `...10`, `...20`). Spelling the row from `BigInt(trunc(base)) + BigInt(i)`
 * keeps the rows distinct at the value the double holds. A negative reads
 * masked to *digits*, the two's-complement arm `hex` takes, so a negative
 * base spells `fffff000` rows exactly as before. */
/** Two's-complement masks by digit count, built once per width.
 *
 * `exactOffset` is the per-row spelling on the past-safe-bound arm, and
 * `formatBytes` hoists one `digits` for a whole dump, so exponentiating
 * `2n ** (digits * 4)` per negative row re-derived one constant per row.
 * Same memo `twoComplement` in format.ts keeps; the mask for a width is a
 * pure function of that width, so caching changes no spelling. Digits here
 * come from `offsetDigits` (8, or the address's own hex length), a handful
 * of widths for the life of the page. */
const COMPLEMENT_MASKS: Array<bigint> = [];

function exactOffset(address: bigint, digits: number): string {
  if (address >= 0n) {
    return address.toString(16).padStart(digits, "0");
  }
  let mask = COMPLEMENT_MASKS[digits];
  if (mask === undefined) {
    mask = 2n ** BigInt(digits * 4) - 1n;
    COMPLEMENT_MASKS[digits] = mask;
  }
  // oxlint-disable-next-line no-bitwise -- BigInt two's-complement mask, the one spelling that holds all 64 bits (see `twoComplement` in format.ts)
  return (address & mask).toString(16).padStart(digits, "0");
}

/** A classic 16-byte-per-row dump: offset, two hex columns, ASCII gutter, in
 * the lowercase `server._format_hex_dump` prints for Potato Mode and `/bytes`. */
export function formatBytes(buffer: ArrayBuffer, baseOffset = 0): string {
  const bytes = new Uint8Array(buffer);
  const { length } = bytes;
  const rows: Array<string> = [];
  // The exact-integer base the row offsets are spelled from past the safe
  // bound (see `exactOffset`): `Math.trunc` matches `hex`'s own reading of a
  // fractional address, and a non-finite base has no integer spelling, so it
  // takes the zero address `hex` spells for such a value.
  const exactBase = Number.isFinite(baseOffset) ? BigInt(Math.trunc(baseOffset)) : 0n;
  // Hoist the width when first and last rows agree (verified case: uniform
  // for any slice not crossing 2^32 or a power-of-16 boundary): the width
  // is monotone in the address, so equal endpoints mean every row between
  // them shares it. Crossing slices fall back to the per-row spelling.
  const lastRow = length === 0 ? 0 : Math.floor((length - 1) / 16) * 16;
  const firstDigits = offsetDigits(baseOffset);
  const uniformDigits = offsetDigits(baseOffset + lastRow) === firstDigits ? firstDigits : null;
  // The arm below was re-derived per row from values fixed for the whole
  // dump: whether the double sum stays exact is a property of the base and
  // the last row, not of the row being spelled. Verbatim hoist -- same
  // trunc, same safe-integer test, same sum -- so both arms spell as before.
  // The sum against lastRow is the same bound the per-row arm checks
  // (`|base| + lastRow <= MAX_SAFE_INTEGER`, what keeps every row's double
  // sum exact).
  const truncBase = Math.trunc(baseOffset);
  const doubleExact =
    Number.isSafeInteger(truncBase) && Math.abs(truncBase) + lastRow <= Number.MAX_SAFE_INTEGER;
  // The exact-integer row address, advanced by one row per step rather than
  // re-spelled `exactBase + BigInt(i)` per row: `BigInt(i)` allocates a fresh
  // bigint per row on the past-2^53 arm only, and the addition is the same
  // value the increment reaches.
  let exactRow = exactBase;
  const ROW_STEP = 16n;
  for (let i = 0; i < length; i += 16) {
    // `hex`, not the open-coded `toString(16)` this used to spell: the row
    // offset is a document-derived address (`section.va + cell.start`), and
    // `(-4096).toString(16)` is `"-1000"`, which `padStart` pads on the left
    // of the MINUS into `"000-1000"`. One spelling per address, so the gutter
    // cannot go on rendering an address the debugger will not accept.
    //
    // The width is 8 for every offset a 32-bit image names, but a 64-bit
    // image's VA needs more: at width 8 `hex` masks an unsafe positive
    // (`> Number.MAX_SAFE_INTEGER`) to its low 32 bits, so a slice at
    // `0x2000000000000000` printed offset `00000000` instead of the
    // address the bytes sit at. Widen the offset to the digits it
    // actually needs (never below 8) so the gutter spells that address;
    // `hex` still masks a negative at the width supplied, matching the
    // Python dump's eight-digit negative arm. Past the safe bound the
    // double has already rounded the stored value (`2**53 + 1` reads
    // `2**53`), so no width recovers digits the precision never held --
    // the spelling at the widened width is the value the double holds,
    // which is what `hex`'s unsafe arm documents. That much the double
    // addition above still gets right for the row it holds; what it loses
    // past 2^53 is the row INDEX (at `2**61` the ULP absorbs `+16`), so
    // the offset is spelled from the exact sum (`exactBase + i`) rather
    // than the absorbed double sum, through `hex`'s own digits: below the
    // safe bound the two spellings are the same string.
    const digits = uniformDigits ?? offsetDigits(baseOffset + i);
    // Below the safe bound the double sum is exact and `hex` owns the
    // spelling; past it the sum absorbs `i`, so the row is spelled from the
    // exact integer sum instead (`exactOffset`).
    const offset = doubleExact
      ? hex(baseOffset + i, digits).slice(2)
      : exactOffset(exactRow, digits);
    exactRow += ROW_STEP;
    const rowEnd = Math.min(i + 16, bytes.length);
    // One string, not two arrays joined per row: the lane separator is a
    // space, widened to two after the eighth lane, which spells the left
    // eight lanes, "  ", then the right eight — byte-equal to joining two
    // arrays that way, without allocating either per row. Spare lanes past
    // rowEnd (a short final row) spell the blank lane either way, so the
    // partial row comes out the same string; the probe
    // test_format_bytes_matches_python_hex_dump_on_every_lane pins the
    // output byte for byte against the Python dump.
    let lanes = "";
    let ascii = "";
    for (let j = i; j < i + 16; j += 1) {
      if (j < rowEnd) {
        // SAFETY: `j < rowEnd <= bytes.length` and both tables are dense
        // over 0..255, so the reads below cannot miss.
        const byte = bytes[j] as number;
        // SAFETY: `byte` is in 0..255 and `HEX_PAIR` is dense over that range.
        lanes += HEX_PAIR[byte] as string;
        // SAFETY: `byte` is in 0..255 and `ASCII_GUTTER` is dense over it.
        ascii += ASCII_GUTTER[byte] as string;
      } else {
        lanes += BLANK_LANE;
      }
      // oxlint-disable-next-line no-nested-ternary, unicorn/no-nested-ternary -- one separator expression in the per-byte lane loop; spelling it as if/else chains three branches the same way for no measured gain
      lanes += j === i + 15 ? "" : j === i + 7 ? "  " : " ";
    }
    rows.push(`${offset}  ${lanes}  |${ascii}|`);
  }
  return rows.join("\n");
}

/** The little-endian readings of the first bytes, plus the printable prefix. */
export function inspectBytes(buffer: ArrayBuffer): Array<InspectorItem> {
  const view = new DataView(buffer);
  const length = buffer.byteLength;
  // The string prefix reads single bytes, the integer lanes read through
  // `view` above: a `Uint8Array` over the same buffer is the one spelling
  // of a byte both read, byte for byte. The lane reads themselves are
  // verbatim; only the per-byte walk changes hands.
  const bytes = new Uint8Array(buffer);
  const read = (size: number, reader: () => string): string =>
    length >= size ? reader() : "N/A";
  const items: Array<InspectorItem> = [
    { label: "int8", value: read(1, () => count(view.getInt8(0))) },
    { label: "uint8", value: read(1, () => count(view.getUint8(0))) },
    { label: "int16", value: read(2, () => count(view.getInt16(0, true))) },
    { label: "uint16", value: read(2, () => count(view.getUint16(0, true))) },
    { label: "int32", value: read(4, () => count(view.getInt32(0, true))) },
    {
      label: "uint32",
      value: read(4, () => {
        const value = view.getUint32(0, true);
        return `${count(value)} (${hex(value, 8)})`;
      }),
    },
    {
      label: "float32",
      value: read(4, () => {
        const value = view.getFloat32(0, true);
        return Number.isFinite(value) ? reading(value) : String(value);
      }),
    },
    {
      label: "float64",
      value: read(8, () => {
        const value = view.getFloat64(0, true);
        return Number.isFinite(value) ? reading(value) : String(value);
      }),
    },
  ];
  let text = "";
  // Hoisted verbatim: the bound is fixed for the whole walk (buffer length
  // and the 64-byte prefix cap), so the per-byte `Math.min` was invariant
  // work inside the loop.
  const prefixLength = Math.min(length, 64);
  for (let i = 0; i < prefixLength; i += 1) {
    // SAFETY: `i < prefixLength <= length`, so `bytes[i]` is in bounds.
    const code = bytes[i] as number;
    if (code === 0) {
      break;
    }
    // SAFETY: `code` is in 0..255 and `ASCII_GUTTER` is dense over it.
    text += ASCII_GUTTER[code] as string;
  }
  items.push({ label: "string (ascii)", value: `"${text}"`, fullWidth: true });
  return items;
}
