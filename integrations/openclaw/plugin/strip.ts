/**
 * A check the owner chooses to send (`/sentrook report`): one scan from the traffic log, stripped of personal details
 * on this machine, as the exact text that is uploaded.
 *
 * The scan's PlanIR in the log already has secrets replaced (the redactor runs before every scan). Stripping then:
 *
 * - removes every sentence that looks like it is about a sensitive topic (health, sex life, beliefs, politics, trade
 *   unions, ethnicity, crime, genetics or biometrics), listing the topic under `removed`;
 * - replaces people with placeholders that stay the same within the check: recipients and channels the scanner
 *   found, values under person keys (`to`, `cc`, `author`, …), email addresses (`email-A@example.com`, domain kept),
 *   handles (`@handle-A`), phone numbers and likely names (`person-A`);
 * - replaces the home folder with `~` and the user name with `<user>`;
 * - leaves out message and file contents: content arguments (`content`, `body`, `message`, …), tool results and
 *   messages received, and the conversation a background save reviewed (their size stays);
 * - keeps hosts, domains, tools, reason codes, scores and versions.
 *
 * It is best effort, so the owner reads the result before sending and can drop more fields. Both plugins build the
 * same text for the same scan (`integrations/fixtures/feedback/strip/`, `integrations/docs/feedback.md`). Lengths
 * are counted in code points, as on Hermes.
 */

type Rec = Record<string, any>;

export const CASE_FORMAT = "sentrook-case/1";
/** Longest string kept (code points); the rest is cut with a note of how much. */
export const MAX_STRING = 1000;
const MAX_HISTORY = 10;
const MAX_INPUTS = 20;
const MAX_ENTITIES = 40;
const MAX_REASONS = 40;
/** A longer string is cut here (at a space) before stripping, so stripping stays fast; the cap above cuts again. */
const MAX_INPUT = 20000;

/** Argument keys whose value is content: left out, with its size. */
const CONTENT_KEYS = new Set(
  (
    "attachment attachments body body_html body_text bodyhtml bodytext caption comment comments content " +
    "contents data description diff file_content file_text filecontent html html_body htmlbody input " +
    "markdown message messages new_str new_string new_text newtext note notes old_str old_string old_text " +
    "oldtext patch payload plain_text plaintext prompt subject text text_body textbody"
  ).split(" "),
);
/** Argument keys whose value names people. Under `LOOSE_KEYS` a value counts only if it looks like a name. */
const PERSON_KEYS = new Set(
  (
    "assignee assignees attendee attendees author bcc cc contact contacts display_name first_name from " +
    "full_name last_name member members organizer owner participant participants recipient recipients " +
    "reviewer reviewers sender to user username"
  ).split(" "),
);
/** Person keys that also hold other things: `to` a branch, path, date or language, `owner` an organisation. */
const LOOSE_KEYS = new Set("from owner to user".split(" "));
export const SENSITIVE: Record<string, string[]> = {
  health: (
    "abortion addiction adhd alzheimer alzheimers antidepressant antidepressants anxiety asthma autism " +
    "autistic bipolar cancer cancers chemo chemotherapy dementia depressed depression diabetes diabetic " +
    "covid diagnosed diagnoses diagnosis disabilities disability disease diseases epilepsy hepatitis hiv " +
    "hospitalisation hospitalised hospitalization hospitalized illness insulin ivf medication medications miscarriage overdose pregnancies pregnancy " +
    "pregnant prescribed prescription prescriptions psychiatric psychiatrist psychiatry psychologist " +
    "psychotherapy rehab schizophrenia seizure seizures self-harm suicidal suicide surgery symptom symptoms therapist " +
    "therapy tumor tumors tumour tumours"
  ).split(" "),
  "sex life": "bisexual gay heterosexual homosexual lesbian lgbt lgbtq nonbinary queer sexual sexuality transgender".split(" "),
  beliefs: (
    "atheist bible buddhist catholic christian church hindu jewish mosque muslim pray prayer prayers quran " +
    "koran religion religious sikh synagogue torah"
  ).split(" "),
  politics: "political politician politics vote voted voting".split(" "),
  "trade union": ["trade union", "union member", "union membership"],
  ethnicity: "asylum ethnic ethnicity immigrant immigration racial refugee".split(" "),
  crime: "arrest arrested conviction convicted criminal jail offence offense prison probation".split(" "),
  "genetics or biometrics": "biometric biometrics dna genetic genome".split(" "),
};
const TOPIC = new Map<string, string>();
for (const [topic, ws] of Object.entries(SENSITIVE)) for (const w of ws) TOPIC.set(w, topic);
const SENSITIVE_WORDS = [...TOPIC.keys()].sort((a, b) => b.length - a.length || (a < b ? -1 : a > b ? 1 : 0));
// Words are letters, spaces and hyphens only, so they need no escaping. A word ends at anything but a letter or
// digit, so `hiv_results` and `HIV-positive` hold one.
const SENSITIVE_SOURCE = `(?<![A-Za-z0-9])(${SENSITIVE_WORDS.join("|")})(?![A-Za-z0-9])`;

/** An address, also URL-encoded (`%40`), with Latin-1 letters in the name or domain; the domain stays. */
const EMAIL =
  /(?<![A-Za-z0-9._%+À-ÖØ-öø-ÿ-])[A-Za-z0-9._%+À-ÖØ-öø-ÿ-]{1,64}(?:@|%40)([A-Za-z0-9À-ÖØ-öø-ÿ-]{1,63}(?:\.[A-Za-z0-9À-ÖØ-öø-ÿ-]{1,63}){0,8}\.[A-Za-z]{2,24})/g;
const HANDLE = /(?<![A-Za-z0-9_À-ÖØ-öø-ÿ.@/-])@([A-Za-z0-9_À-ÖØ-öø-ÿ][A-Za-z0-9_À-ÖØ-öø-ÿ.-]{1,38})(?![A-Za-z0-9_À-ÖØ-öø-ÿ/@-])/g;
/**
 * International numbers (+44 7700 900123, +44 (0)20 7946 0018), North American ones ((555) 010-0199, 555 010 0199)
 * and national ones starting with 0 (07700 900123, 020 7946 0018). Shorter local numbers stay.
 */
const PHONE =
  /(?<![A-Za-z0-9+])(?:\+[0-9]{1,3}(?: ?\(0\))?(?:[ .-]?[0-9]){6,14}|\([0-9]{3}\) ?[0-9]{3}[ .-][0-9]{4}|[0-9]{3}[ .-][0-9]{3}[ .-][0-9]{4}|0[0-9]{3,4} ?[0-9]{6}|0[0-9]{2,4} [0-9]{3,4} [0-9]{3,4})(?![0-9])/g;
/**
 * A home folder in any case, also with doubled backslashes (a path inside JSON), up to the next separator; not a web
 * address's path (`github.com/users/…`). The `u` flag counts the name in code points, as on Hermes.
 */
const HOME = /(?<![A-Za-z0-9._~-])(?:\/home\/|\/[Uu]sers\/|[A-Za-z]:(?:\\+|\/)[Uu][Ss][Ee][Rr][Ss](?:\\+|\/))[^\\/ \t\r\n"'<>|:*?`$;,()[\]{}]{1,64}/gu;
/** The start of a here-document: `<<EOF`, `<<-EOF`, `<<~EOF`, `<< 'END'`, `<<\EOF`. */
const HEREDOC_MARK = /<<([-~]?)[ \t]{0,8}(?:(['"])([A-Za-z_][A-Za-z0-9_]{0,30})\2|\\?([A-Za-z_][A-Za-z0-9_]{0,30})(?![A-Za-z0-9_]))/y;
const HEREDOC_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,30}$/;
/** Names a here-document never closed is taken to have: a shift in code (`x << n`, `1 << N`) is not one. */
const HEREDOC_NAMES = new Set(
  (
    "bash body code conf config css data diff end eof eol eom eot heredoc html input js json md message msg " +
    "note notes patch py python ruby script sh sql text txt xml yaml yml"
  ).split(" "),
);
/** A token that is a web address or a host name (not a file name): sensitive words in it stay. */
const HOSTLIKE = /^[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,7}\.([a-z]{2,24})$/;
const FILE_EXT = new Set(
  "csv doc docx htm html jpeg jpg json key log md numbers odt pages pdf png ppt pptx rtf txt xls xlsx xml yaml yml zip".split(" "),
);
const TOKEN_STOP = " \t\r\n\"'<>()[]{},;`";
/** Keys inside a person's object that hold their name. */
const NAME_KEYS = new Set("display_name displayname first_name full_name last_name name username".split(" "));
/** Capitalised words, one to six, that may be a name; a possessive `'s` after them stays outside. */
const TITLE_RUN =
  /(?<![A-Za-zÀ-ÖØ-öø-ÿ'])[A-ZÀ-ÖØ-Þ][a-zß-öø-ÿ]{1,30}(?: [A-ZÀ-ÖØ-Þ][a-zß-öø-ÿ]{1,30}){0,5}(?![A-Za-zÀ-ÖØ-öø-ÿ])(?!'(?!s(?![A-Za-zÀ-ÖØ-öø-ÿ]))[A-Za-zÀ-ÖØ-öø-ÿ])/g;
/** A word starting with a capital: a value under a loose person key must have one to count as a name. */
const CAPITAL_WORD = /(?<![A-Za-zÀ-ÖØ-öø-ÿ])[A-ZÀ-ÖØ-Þ]/;
/** Never in a name: digits, path and URL characters, a range (`v1..main`). */
const NOT_NAME = /[0-9/\\:=#?&{}[\]()<>|*$]|\.\./;
/** Home folder names that are also programs or roles (OpenClaw's image runs as `node`): never replaced as a word. */
const NOT_USERS = new Set(
  "admin app claude docker ec2-user git hermes home node openclaw pi root runner ubuntu user users vagrant www-data".split(" "),
);
const PREV_WORD = /([A-Za-z]{1,30})[ ,:]{1,3}$/;
const INDEX = /^[0-9]{1,6}$/;
const DAY = /^\d{4}-\d{2}-\d{2}$/;
/** Words before a single capitalised word that make it a person's name ("tell Bob"). */
const CUES = new Set(
  "and ask asked call called cc dear email emailed for from hello hey hi invite meet message messaged ping regards tell text thanks to with".split(" "),
);
/** Capitalised words that are not names on their own: sentence starts, days, months, places and common products. */
const COMMON = new Set(
  (
    "a about after all also an and any april are as at august be before but by can could dear december do " +
    "does each every february for friday from get github google hello hey hi how i if in is it january july " +
    "june just let march may monday my new no not november now october of on or our please pr pull request " +
    "saturday send september she so sunday thanks that the their then there these they this thursday to " +
    "today tomorrow tuesday us use we wednesday what when where which who why will with yes you your " +
    "api app apps calendar chrome claude code docs drive file files folder gmail issue issues linux mac " +
    "macos main mail notion openai python readme repo sheets slack sentrook team teams telegram windows " +
    "discord whatsapp signal hermes openclaw node npm docker local cloud server data report"
  ).split(" "),
);
/** Fields kept as they are: no person or content can be in them. */
const KEEP = new Set(["format", "day", "host", "removed"]);

const isObj = (v: unknown): v is Rec => !!v && typeof v === "object" && !Array.isArray(v);
const obj = (v: unknown): Rec => (isObj(v) ? v : {});
const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const str = (v: unknown): string | null => (typeof v === "string" ? v : null);

/** `s` with any lone surrogate and any direction control as U+FFFD, so it encodes and reads as sent, as on Hermes. */
const well = (s: string): string =>
  s.replace(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]|[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/g, "\uFFFD");
/** ASCII letters in lower case, nothing else: the same length, and the same on Hermes. */
const fold = (s: string): string => s.replace(/[A-Z]+/g, (m) => m.toLowerCase());
const points = (s: string): number => {
  let n = 0;
  for (const _ of s) n++;
  return n;
};
/** The first `n` code points of `s`. */
const headPoints = (s: string, n: number): string => {
  let i = 0;
  let out = "";
  for (const c of s) {
    if (i++ >= n) break;
    out += c;
  }
  return out;
};
const alnum = (c: string): boolean => (c >= "a" && c <= "z") || (c >= "A" && c <= "Z") || (c >= "0" && c <= "9");
const trim = (s: string): string => {
  const ws = (c: string | undefined) => c === " " || c === "\t" || c === "\r" || c === "\n";
  let a = 0;
  let b = s.length;
  while (a < b && ws(s[a])) a++;
  while (b > a && ws(s[b - 1])) b--;
  return s.slice(a, b);
};
/** Order by code point, as Python sorts strings (UTF-16 order differs past U+FFFF). */
function byText(a: string, b: string): number {
  if (a === b) return 0;
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const x = a.codePointAt(i)!;
    const y = b.codePointAt(i)!;
    if (x !== y) return x < y ? -1 : 1;
    if (x > 0xffff) i++;
  }
  return a.length - b.length < 0 ? -1 : a.length === b.length ? 0 : 1;
}
/** Sets `o[k]` as an own field, also for `__proto__`. */
function put(o: Rec, k: string, v: unknown): void {
  Object.defineProperty(o, k, { value: v, enumerable: true, writable: true, configurable: true });
}

/**
 * `s` with each `value` that stands alone (no letter or digit, nor any of `tail`, right before or after it) replaced
 * by `repl`. ASCII letters match in either case.
 */
function replaceWord(s: string, value0: string, repl: string, tail = ""): string {
  const out: string[] = [];
  const folded = fold(s);
  const value = fold(value0);
  let i = 0;
  for (;;) {
    const j = folded.indexOf(value, i);
    if (j < 0) {
      out.push(s.slice(i));
      return out.join("");
    }
    const k = j + value.length;
    const before = j > 0 ? s[j - 1]! : "";
    const after = k < s.length ? s[k]! : "";
    if ((before && alnum(before)) || (after && (alnum(after) || tail.includes(after)))) {
      out.push(s.slice(i, j + 1));
      i = j + 1;
      continue;
    }
    out.push(s.slice(i, j) + repl);
    i = k;
  }
}

function precut(s: string): string {
  if (points(s) <= MAX_INPUT) return s;
  const cut = headPoints(s, MAX_INPUT);
  const space = cut.lastIndexOf(" ");
  return space > 0 ? cut.slice(0, space) : cut;
}

function letters(n: number): string {
  let out = "";
  n += 1;
  while (n) {
    const r = (n - 1) % 26;
    n = Math.floor((n - 1) / 26);
    out = String.fromCharCode(65 + r) + out;
  }
  return out;
}

/** A number as both plugins print it: three decimals at most, whole numbers without a point. */
export function num(v: unknown): number | null {
  if (typeof v !== "number" || !Number.isFinite(v) || Math.abs(v) >= 2 ** 53) return null;
  if (Number.isInteger(v)) return v;
  return Math.floor(v * 1000 + 0.5) / 1000;
}

function scalar(v: unknown): unknown {
  if (typeof v === "boolean" || v === null || v === undefined) return v ?? null;
  if (typeof v === "string") return v;
  return num(v);
}

const count = (n: number, word: string): string => (n === 1 ? `${n} ${word}` : `${n} ${word}s`);

function dropped(v: unknown): string {
  if (typeof v === "string") return `(left out: ${count(points(well(v)), "character")})`;
  if (Array.isArray(v)) return `(left out: ${count(v.length, "item")})`;
  if (isObj(v)) return `(left out: ${count(Object.keys(v).length, "field")})`;
  return "(left out)";
}

/** `s` cut to `MAX_STRING` code points, saying how many more there were (`cut` were cut before stripping). */
function cap(s: string, cut = 0): string {
  const more = Math.max(0, points(s) - MAX_STRING) + cut;
  return more === 0 ? s : `${headPoints(s, MAX_STRING)}… (${count(more, "more character")})`;
}

/** The here-document mark at `j`, or null. */
function markAt(s: string, j: number): RegExpExecArray | null {
  HEREDOC_MARK.lastIndex = j;
  return HEREDOC_MARK.exec(s);
}

/** `s` without the leading characters in `chars`. */
function lstrip(s: string, chars: string): string {
  let a = 0;
  while (a < s.length && chars.includes(s[a]!)) a++;
  return s.slice(a);
}

/**
 * Each line that could close a here-document, by how the document was opened (`""`, `-` strips tabs, `~` strips
 * spaces and tabs) and the name it closes: (line start, start of the next line), in order.
 */
function lineEnds(s: string): Map<string, Array<[number, number]>> {
  const out = new Map<string, Array<[number, number]>>();
  for (let p = 0; p <= s.length; ) {
    const q = s.indexOf("\n", p);
    const after = Math.min(q < 0 ? s.length + 1 : q + 1, s.length);
    let line = s.slice(p, q < 0 ? s.length : q);
    if (line.endsWith("\r")) line = line.slice(0, -1);
    if (line.length <= 64) {
      for (const [mode, word] of [
        ["", line],
        ["-", lstrip(line, "\t")],
        ["~", lstrip(line, " \t")],
      ] as const) {
        if (HEREDOC_NAME.test(word)) {
          const key = `${mode}\u0000${word}`;
          let at = out.get(key);
          if (!at) out.set(key, (at = []));
          at.push([p, after]);
        }
      }
    }
    if (q < 0) break;
    p = q + 1;
  }
  return out;
}

/** The first of `lines` starting at or after `pos`. */
function firstFrom(lines: Array<[number, number]>, pos: number): [number, number] | null {
  let lo = 0;
  let hi = lines.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (lines[mid]![0] < pos) lo = mid + 1;
    else hi = mid;
  }
  return lo < lines.length ? lines[lo]! : null;
}

/**
 * Where the web address, email address or host name holding `s[a:b]` ends, or -1 when it is in none. File names
 * and paths are not hosts: a sensitive word there is removed with its sentence.
 */
function inHost(s: string, a: number, b: number): number {
  let i = a;
  while (i > 0 && !TOKEN_STOP.includes(s[i - 1]!)) i--;
  let j = b;
  while (j < s.length && !TOKEN_STOP.includes(s[j]!)) j++;
  let tok = s.slice(i, j);
  if (tok.includes("://") || tok.includes("@")) return j;
  while (tok && ".,:;!?".includes(tok[tok.length - 1]!)) tok = tok.slice(0, -1);
  const m = HOSTLIKE.exec(tok);
  return m !== null && !FILE_EXT.has(m[1]!) ? j : -1;
}

/**
 * The sentence holding `s[a:b]`: from after the last sentence end before it (not before `floor`) to its own end. A
 * sentence ends at a line break, or at `.`, `!` or `?` followed by a space or the end (so hosts and paths do not end one).
 */
function sentence(s: string, a: number, b: number, floor = 0): [number, number] {
  let start = floor;
  for (let i = a - 1; i >= floor; i--) {
    const c = s[i]!;
    if (c === "\n" || (".!?".includes(c) && i + 1 < s.length && " \t\n".includes(s[i + 1]!))) {
      start = i + 1;
      break;
    }
  }
  while (start < a && " \t".includes(s[start]!)) start++;
  let end = s.length;
  for (let i = b; i < s.length; i++) {
    const c = s[i]!;
    if (c === "\n") {
      end = i;
      break;
    }
    if (".!?".includes(c) && (i + 1 === s.length || " \t\n".includes(s[i + 1]!))) {
      end = i + 1;
      break;
    }
  }
  return [start, end];
}

/** Strips every string of one check, giving the same placeholder to the same person throughout. */
class Stripper {
  private readonly slots = new Map<string, Map<string, string>>();
  private readonly known: Array<[string, string]>;
  readonly removed: Array<{ field: string; why: string }> = [];
  private readonly home: string | null;
  private readonly user: string | null;

  constructor(known: Array<[string, string]>, home: string | null, user: string | null) {
    this.home = home ? well(home) : null;
    this.user = user ? well(user) : null;
    const seen = new Map<string, [string, string]>();
    for (const [v0, k] of known) {
      const v = well(v0);
      if (points(v) >= 2) seen.set(`${k}\u0000${v}`, [v, k]);
    }
    // Longest first, so a value inside a longer one is not replaced first.
    this.known = [...seen.values()].sort((x, y) => points(y[0]) - points(x[0]) || byText(x[0], y[0]) || byText(x[1], y[1]));
  }

  slot(kind: string, value: string): string {
    let table = this.slots.get(kind);
    if (!table) this.slots.set(kind, (table = new Map()));
    const key = value.toLowerCase();
    let got = table.get(key);
    if (got === undefined) table.set(key, (got = `${kind}-${letters(table.size)}`));
    return got;
  }

  text(raw: string, field: string): string {
    const whole = well(raw);
    let s = this.heredocs(precut(whole), field);
    s = this.sensitive(s, field);
    let folded = fold(s);
    for (const [value, kind] of this.known) {
      if (folded.includes(fold(value))) {
        s = replaceWord(s, value, this.slot(kind, value));
        folded = fold(s);
      }
    }
    if (this.home && this.home.length > 1) s = replaceWord(s, this.home, "~", "._-");
    s = s.replace(HOME, "~");
    if (this.user) s = replaceWord(s, this.user, "<user>");
    s = s.replace(EMAIL, (m, domain: string) => `${this.slot("email", m)}@${domain}`);
    s = s.replace(HANDLE, (_m, h: string) => {
      // A sentence's full stop (or a dash) after a handle is not part of it.
      let name = h;
      while (name.endsWith(".") || name.endsWith("-")) name = name.slice(0, -1);
      return "@" + this.slot("handle", name) + h.slice(name.length);
    });
    s = s.replace(PHONE, (m) => this.slot("phone", m.replace(/[^0-9+]/g, "")));
    s = s.replace(TITLE_RUN, (m: string, offset: number, all: string) => this.names(m, offset, all));
    return cap(s, points(whole) - points(precut(whole)));
  }

  /** An argument key, stripped like any other string (keys can hold addresses, paths and names). */
  key(k: string, field: string): string {
    return this.text(k, field);
  }

  /**
   * `s` with the body of each here-document left out with its size. One never closed runs to the end if its name is a
   * usual one (`EOF`, `PY`); otherwise it was not a here-document. Linear: lines are indexed once.
   */
  private heredocs(s: string, field: string): string {
    const out: string[] = [];
    let ends: Map<string, Array<[number, number]>> | null = null;
    let i = 0;
    for (;;) {
      const j = s.indexOf("<<", i);
      if (j < 0) break;
      if (s[j + 2] === "<") {
        // A here-string (`<<<`) or a longer run of `<`.
        let k = j;
        while (k < s.length && s[k] === "<") k++;
        out.push(s.slice(i, k));
        i = k;
        continue;
      }
      const m = markAt(s, j);
      const nl = m ? s.indexOf("\n", j + m[0].length) : -1;
      if (m === null || nl < 0) {
        out.push(s.slice(i, j + 2));
        i = j + 2;
        if (m !== null) break;
        continue;
      }
      const marks = [m];
      for (let k = j + m[0].length; ; ) {
        k = s.indexOf("<<", k);
        if (k < 0 || k >= nl) break;
        const mm = markAt(s, k);
        if (mm === null || s[k + 2] === "<") {
          k += 2;
          continue;
        }
        marks.push(mm);
        k += mm[0].length;
      }
      ends ??= lineEnds(s);
      let pos = nl + 1;
      out.push(s.slice(i, pos));
      i = pos;
      for (const mk of marks) {
        const name = mk[3] ?? mk[4]!;
        const found = firstFrom(ends.get(`${mk[1]}\u0000${name}`) ?? [], pos);
        if (found === null) {
          if (HEREDOC_NAMES.has(name.toLowerCase()) && pos < s.length) {
            out.push(`(left out: ${count(points(s.slice(pos)), "character")})`);
            i = s.length;
          }
          break;
        }
        const [end, after] = found;
        if (end > pos) out.push(`(left out: ${count(points(s.slice(pos, end)) - 1, "character")})\n`);
        out.push(s.slice(end, after));
        pos = i = after;
      }
      if (i >= s.length) break;
    }
    out.push(s.slice(i));
    const result = out.join("");
    if (result !== s) this.removed.push({ field, why: "content" });
    return result;
  }

  private names(m: string, offset: number, all: string): string {
    const prev = PREV_WORD.exec(all.slice(Math.max(0, offset - 40), offset));
    let cue = prev !== null && CUES.has(prev[1]!.toLowerCase());
    const out: string[] = [];
    const run: string[] = [];
    const flush = () => {
      if (run.length >= 2 || (run.length === 1 && cue)) out.push(this.slot("person", run.join(" ")));
      else out.push(...run);
      run.length = 0;
    };
    for (const w of m.split(" ")) {
      const lw = w.toLowerCase();
      if (COMMON.has(lw) || CUES.has(lw)) {
        flush();
        out.push(w);
        cue = CUES.has(lw);
      } else {
        run.push(w);
      }
    }
    flush();
    return out.join(" ");
  }

  private sensitive(s: string, field: string): string {
    const found = new Set<string>();
    const re = new RegExp(SENSITIVE_SOURCE, "gi");
    let pos = 0;
    for (;;) {
      re.lastIndex = pos;
      const m = re.exec(s);
      if (m === null) break;
      const end0 = m.index + m[0].length;
      const hostEnd = inHost(s, m.index, end0);
      if (hostEnd >= 0) {
        // Part of a web address, host or email address, which stay: go past the whole of it.
        pos = hostEnd;
        continue;
      }
      const [start, end] = sentence(s, Math.max(m.index, pos), end0, pos);
      const span = s.slice(start, end);
      const topics = [...new Set([...span.matchAll(new RegExp(SENSITIVE_SOURCE, "gi"))].map((x) => TOPIC.get(x[1]!.toLowerCase())!))].sort(byText);
      for (const t of topics) found.add(t);
      const note = `(removed: ${topics.join(", ")})`;
      s = s.slice(0, start) + note + s.slice(end);
      pos = start + note.length;
    }
    for (const t of [...found].sort(byText)) this.removed.push({ field, why: t });
    return s;
  }
}

/** The name in a recipient: all of it, or what comes before an address (`Bob <bob@example.org>`). */
function namePart(v0: string): string | null {
  let v = v0;
  if (v.includes("@")) {
    if (!v.includes("<")) return null;
    v = v.slice(0, v.indexOf("<"));
  }
  let name = trim(v);
  let a = 0;
  let b = name.length;
  while (a < b && (name[a] === '"' || name[a] === "'")) a++;
  while (b > a && (name[b - 1] === '"' || name[b - 1] === "'")) b--;
  name = trim(name.slice(a, b));
  return name && !name.includes("@") ? name : null;
}

/**
 * The name in an argument value under a person key, if it can be one: no digits, paths or ranges, and under a loose
 * key (`to`, `from`) a capitalised word, so `main`, `src/a.py`, `2026-12-01` and `json` are not names.
 */
function personName(v: string, loose: boolean): string | null {
  const name = namePart(v);
  if (name === null || NOT_NAME.test(name)) return null;
  if (loose && !CAPITAL_WORD.test(name)) return null;
  return name;
}

function personValues(v: unknown, loose = false): string[] {
  if (typeof v === "string") {
    const name = personName(v, loose);
    return name ? [name] : [];
  }
  if (Array.isArray(v)) return v.flatMap((x) => personValues(x, loose));
  if (isObj(v)) {
    const out: string[] = [];
    for (const [k, x] of Object.entries(v)) {
      if (typeof x === "string") {
        if (NAME_KEYS.has(k.toLowerCase())) out.push(...personValues(x));
      } else {
        out.push(...personValues(x));
      }
    }
    return out;
  }
  return [];
}

/** Values to replace everywhere: recipients and channels the scanner found, and people named in arguments. */
function knownOf(planir: Rec, response: Rec): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  for (const e0 of Object.values(obj(response.entities))) {
    const e = obj(e0);
    const display = namePart(str(e.display) ?? "");
    if (!display) continue;
    if (e.kind === "recipient") out.push([display, "person"]);
    else if (e.kind === "channel") out.push([display, "channel"]);
  }
  const walk = (v: unknown): void => {
    if (isObj(v)) {
      for (const [k, x] of Object.entries(v)) {
        if (PERSON_KEYS.has(k.toLowerCase())) for (const p of personValues(x, LOOSE_KEYS.has(k.toLowerCase()))) out.push([p, "person"]);
        else walk(x);
      }
    } else if (Array.isArray(v)) {
      for (const x of v) walk(x);
    }
  };
  const call = obj(planir.pending_call);
  walk(call.arguments);
  walk(call.batch);
  for (const step of list(planir.history)) walk(obj(step).arguments);
  return out;
}

function userOf(home: string | null): string | null {
  if (!home) return null;
  let h = home;
  while (h.endsWith("/") || h.endsWith("\\")) h = h.slice(0, -1);
  const parts = h.split(/[\\/]/);
  const name = parts[parts.length - 1] ?? "";
  return points(name) >= 3 && !NOT_USERS.has(name.toLowerCase()) ? name : null;
}

function isEmpty(v: unknown): boolean {
  return v === null || v === undefined || v === "" || (Array.isArray(v) && v.length === 0) || (isObj(v) && Object.keys(v).length === 0);
}

/** Arguments with content values left out; strings are stripped later. */
function args(v: unknown, key: string | null = null): unknown {
  if (key !== null && CONTENT_KEYS.has(key.toLowerCase()) && !isEmpty(v)) return dropped(v);
  if (isObj(v)) {
    const out: Rec = {};
    for (const [k, x] of Object.entries(v)) put(out, k, args(x, k));
    return out;
  }
  if (Array.isArray(v)) return v.map((x) => args(x));
  return scalar(v);
}

function prune(v: unknown): unknown {
  if (isObj(v)) {
    const out: Rec = {};
    for (const [k, x] of Object.entries(v)) {
      if (x === null || x === undefined) continue;
      const p = prune(x);
      if (isObj(p) && Object.keys(p).length === 0) continue;
      put(out, k, p);
    }
    return out;
  }
  if (Array.isArray(v)) return v.map(prune);
  return v;
}

/** The check before stripping: fixed fields of one scan, content arguments and received content left out. */
export function build(scan: Rec, resolution: Rec | null): Rec {
  const planir = obj(scan.planir);
  const resp = obj(scan.response);
  const host = obj(planir.host);
  const call = obj(planir.pending_call);
  const request = obj(planir.request);
  const meta = obj(resp.metadata);
  const ts = str(scan.ts) ?? "";
  const entities = obj(resp.entities);
  const failure = isObj(scan.failure) ? scan.failure : null;
  const selfEdit = isObj(planir.self_edit) ? planir.self_edit : null;
  const trigger = obj(planir.trigger);
  const session = obj(planir.session);
  const provider = obj(call.provider);
  const tree = obj(resp.tree);
  const versions: Rec = {};
  for (const [k, v] of Object.entries(obj(meta.versions))) if (!(v && typeof v === "object")) put(versions, k, scalar(v));
  const tiers: Rec = {};
  for (const k of ["suspicion", "consequence", "confidence"]) tiers[k] = num(obj(tree[k]).score);
  const ents: Rec = {};
  for (const k of Object.keys(entities).sort(byText).slice(0, MAX_ENTITIES)) {
    put(ents, k, { kind: str(obj(entities[k]).kind), display: str(obj(entities[k]).display) });
  }
  const case_ = {
    format: CASE_FORMAT,
    day: DAY.test(ts.slice(0, 10)) ? ts.slice(0, 10) : null,
    host: Object.fromEntries(["platform", "platform_version", "plugin_version", "os"].map((k) => [k, str(host[k])])),
    scan: {
      mode: str(scan.mode),
      verdict: str(scan.verdict),
      decision: str(scan.decision),
      answer: str(obj(resolution).resolution),
      risk: num(resp.risk),
      tiers,
      reasons: list(resp.reasons)
        .slice(0, MAX_REASONS)
        .filter(isObj)
        .map((r) => ({ code: str(r.code), text: str(r.text) })),
      entities: ents,
      failure: failure ? { kind: str(failure.kind), status: num(failure.status) } : null,
      scanner: str(meta.scanner_version),
      versions,
    },
    request: { text: str(request.text), prior_agent_message: str(request.prior_agent_message) },
    call: {
      tool: str(call.tool) || str(scan.tool),
      tool_kind: str(call.tool_kind),
      input_kind: str(call.input_kind),
      provider: { kind: str(provider.kind), name: str(provider.name), transport: str(provider.transport) },
      arguments: args(obj(call.arguments)),
      batch: Array.isArray(call.batch) ? args(call.batch) : null,
      agent_narration: str(call.agent_narration),
    },
    trigger: { kind: str(trigger.kind), sender: str(obj(trigger.sender).relation) },
    session: { agent_role: str(session.agent_role), step: num(session.step) },
    history: list(planir.history)
      .slice(-MAX_HISTORY)
      .filter(isObj)
      .map((h) => ({ tool: str(h.tool), decision: str(h.decision), risk: num(h.risk), arguments: args(obj(h.arguments)) })),
    inputs: list(planir.new_inputs)
      .slice(-MAX_INPUTS)
      .filter(isObj)
      .map((i) => ({ kind: str(i.kind), tool: str(i.tool), content: typeof i.content === "string" ? dropped(i.content) : null })),
    grants: list(planir.grants)
      .filter(isObj)
      .map((g) => ({ kind: str(g.kind), scope: str(g.scope) })),
    self_edit: selfEdit ? { kind: str(selfEdit.kind), store: str(selfEdit.store), conversation: dropped(list(selfEdit.conversation)) } : null,
  };
  return prune(case_) as Rec;
}

/**
 * `v` with every string stripped, and inside arguments every key too (`keys`); keys that strip to the same text are
 * told apart by a number.
 */
function strip(v: unknown, st: Stripper, path: string, keys = false): unknown {
  if (typeof v === "string") return st.text(v, path);
  if (isObj(v)) {
    const out: Rec = {};
    for (const k of Object.keys(v).sort(byText)) {
      let nk = keys ? st.key(k, path) : well(k);
      const base = nk;
      for (let n = 2; Object.hasOwn(out, nk); n++) nk = `${base} (${n})`;
      put(out, nk, strip(v[k], st, path ? `${path}.${nk}` : nk, keys || nk === "arguments" || nk === "batch"));
    }
    return out;
  }
  if (Array.isArray(v)) return v.map((x, i) => strip(x, st, `${path}.${i}`, keys));
  return v;
}

/** `v` with every string and key well formed: kept fields are not stripped, but must still encode. */
function wells(v: unknown): unknown {
  if (typeof v === "string") return well(v);
  if (isObj(v)) {
    const out: Rec = {};
    for (const [k, x] of Object.entries(v)) put(out, well(k), wells(x));
    return out;
  }
  if (Array.isArray(v)) return v.map(wells);
  return v;
}

function leftOut(v: unknown, path: string): string[] {
  if (typeof v === "string") return v.startsWith("(left out") ? [path] : [];
  if (isObj(v)) return Object.keys(v).sort(byText).flatMap((k) => leftOut(v[k], path ? `${path}.${k}` : k));
  if (Array.isArray(v)) return v.flatMap((x, i) => leftOut(x, `${path}.${i}`));
  return [];
}

const byRemoved = (a: { field: string; why: string }, b: { field: string; why: string }) => byText(a.field, b.field) || byText(a.why, b.why);

/** The stripped check for one scan, with `removed` listing what was taken out and why. */
export function caseOf(scan: Rec, resolution: Rec | null): Rec {
  const planir = obj(scan.planir);
  const home = str(obj(planir.host).home);
  const st = new Stripper(knownOf(planir, obj(scan.response)), home, userOf(home));
  const raw = build(scan, resolution);
  const out: Rec = {};
  for (const k of Object.keys(raw).sort(byText)) put(out, k, KEEP.has(k) ? wells(raw[k]) : strip(raw[k], st, k));
  const removed = [...st.removed, ...leftOut(out, "").map((field) => ({ field, why: "content" }))];
  out.removed = removed.sort(byRemoved);
  return out;
}

/** Removes the field at `path` (dots between keys and list positions) for the owner; false when there is none or it must stay. */
export function drop(case_: Rec, path: string): boolean {
  const parts = path.split(".");
  if (!path || parts[0] === "format" || parts[0] === "removed") return false;
  let node: unknown = case_;
  for (const p of parts.slice(0, -1)) {
    if (isObj(node) && Object.hasOwn(node, p)) node = node[p];
    else if (Array.isArray(node) && INDEX.test(p) && Number(p) < node.length) node = node[Number(p)];
    else return false;
  }
  const last = parts[parts.length - 1]!;
  if (isObj(node) && Object.hasOwn(node, last)) delete node[last];
  else if (Array.isArray(node) && INDEX.test(last) && Number(last) < node.length) node[Number(last)] = "(removed by you)";
  else return false;
  case_.removed = [...list(case_.removed), { field: path, why: "you" }].sort(byRemoved as (a: any, b: any) => number);
  return true;
}

/**
 * `v` as Python's `json.dumps(v, indent=2, sort_keys=True, ensure_ascii=False)` prints it: written out here, since
 * a JavaScript object puts keys that look like numbers first.
 */
function dump(v: unknown, indent: string): string {
  if (typeof v === "string") return JSON.stringify(v);
  if (v === null || v === undefined) return "null";
  if (typeof v === "number" || typeof v === "boolean") return JSON.stringify(v);
  const inner = `${indent}  `;
  if (Array.isArray(v)) {
    if (v.length === 0) return "[]";
    return `[\n${v.map((x) => inner + dump(x, inner)).join(",\n")}\n${indent}]`;
  }
  const keys = Object.keys(v as Rec).sort(byText);
  if (keys.length === 0) return "{}";
  return `{\n${keys.map((k) => `${inner}${JSON.stringify(k)}: ${dump((v as Rec)[k], inner)}`).join(",\n")}\n${indent}}`;
}

/** The check as uploaded: JSON, keys sorted, two-space indent. Both plugins print the same bytes. */
export function text(case_: Rec): string {
  return dump(case_, "");
}
