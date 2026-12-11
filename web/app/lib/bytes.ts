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
 * Tables make the row fixed lookups plus two joins. */
const HEX_PAIR: Array<string> = Array.from({ length: 256 }, (_, b) =>
  b.toString(16).padStart(2, "0"),
);
const ASCII_GUTTER: Array<string> = Array.from({ length: 256 }, (_, b) => asciiChar(b));
const BLANK_LANE = "  ";

/** A classic 16-byte-per-row dump: offset, two hex columns, ASCII gutter, in
 * the lowercase `server._format_hex_dump` prints for Potato Mode and `/bytes`. */
export function formatBytes(buffer: ArrayBuffer, baseOffset = 0): string {
  const bytes = new Uint8Array(buffer);
  const rows: Array<string> = [];
  for (let i = 0; i < bytes.length; i += 16) {
    // `hex`, not the open-coded `toString(16)` this used to spell: the row
    // offset is a document-derived address (`section.va + cell.start`), and
    // `(-4096).toString(16)` is `"-1000"`, which `padStart` pads on the left
    // of the MINUS into `"000-1000"`. One spelling per address, so the gutter
    // cannot go on rendering an address the debugger will not accept.
    const offset = hex(baseOffset + i, 8).slice(2);
    const rowEnd = Math.min(i + 16, bytes.length);
    const left: Array<string> = [];
    const right: Array<string> = [];
    let ascii = "";
    for (let j = i; j < i + 16; j += 1) {
      // Read the byte once, not three times (lane, `??` fallback and gutter):
      // in-bounds it is a number, and both tables are dense over 0..255, so
      // the fallbacks never fired. The probe in
      // test_format_bytes_matches_python_hex_dump_on_every_lane pins the
      // output byte for byte against the Python dump.
      if (j < rowEnd) {
        const byte = bytes[j] ?? 0;
        const lane = HEX_PAIR[byte] ?? BLANK_LANE;
        if (j < i + 8) {
          left.push(lane);
        } else {
          right.push(lane);
        }
        ascii += ASCII_GUTTER[byte] ?? UNPRINTABLE;
      } else if (j < i + 8) {
        left.push(BLANK_LANE);
      } else {
        right.push(BLANK_LANE);
      }
    }
    rows.push(`${offset}  ${left.join(" ")}  ${right.join(" ")}  |${ascii}|`);
  }
  return rows.join("\n");
}

/** The little-endian readings of the first bytes, plus the printable prefix. */
export function inspectBytes(buffer: ArrayBuffer): Array<InspectorItem> {
  const view = new DataView(buffer);
  const length = buffer.byteLength;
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
  for (let i = 0; i < Math.min(length, 64); i += 1) {
    const code = view.getUint8(i);
    if (code === 0) {
      break;
    }
    text += asciiChar(code);
  }
  items.push({ label: "string (ascii)", value: `"${text}"`, fullWidth: true });
  return items;
}
