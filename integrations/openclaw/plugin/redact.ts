/**
 * Host-side redaction, applied to everything that leaves the host (the PlanIR sent to Sentrook and
 * the local traffic log).
 *
 * `standard` replaces secrets with `⟦secret:<kind>:<ref>⟧`. The ref is a keyed hash of the value, so
 * the same secret gets the same placeholder across steps of a session without the value ever being
 * stored. Recipients, hosts and email addresses stay: the scanner needs them to judge whether a call
 * matches the request. Content is capped head and tail, since a payload placed after a cut-off is
 * the obvious evasion.
 *
 * Every pattern does bounded work per position (no nested quantifiers; quoted values use the
 * unrolled `[^"\\]*(?:\\.[^"\\]*)*` form).
 */

import { createHmac } from "node:crypto";

import { trimEndChars } from "./text.ts";

export type RedactionLevel = "off" | "standard" | "strict";

export interface Redactor {
  level: RedactionLevel;
  string(text: string): string;
  value<T>(value: T): T;
}

interface Shape {
  kind: string;
  re: RegExp;
  /** Replace only this named group; the rest of the match (a key, a scheme) stays. */
  group?: string;
  /** A match counts only when its value passes this check. */
  check?: (value: string) => boolean;
}

const KEY_NAMES =
  "api[_-]?key|apikey|secret[_-]?key|secret|token|access[_-]?key|private[_-]?key|passw(?:or)?d|passwd|passphrase" +
  "|client[_-]?secret|auth[_-]?token|bearer";
/**
 * A key that ends in a credential word: `GITHUB_TOKEN`, `api_key`, `secretAccessKey`, `logintoken`, and `tok`.
 * A key with letters before its credential word starts at a word boundary; a bare credential word may follow
 * `_` (`MY_VERY_LONG_SERVICE_NAME_TOKEN`). A key right after `/` (a URL segment) or `⟦` (a placeholder label)
 * does not count.
 */
const CREDENTIAL_KEY =
  `(?:(?<![A-Za-z0-9/⟦_.-])[A-Za-z0-9_.-]{1,40}(?:${KEY_NAMES})|(?<![A-Za-z0-9/⟦])(?:${KEY_NAMES}|tok))(?![A-Za-z0-9])`;

/** Words that introduce a secret in prose: "the database password is X", "gateway token X". */
const PROSE_CUES = "password|passwd|passphrase|token|secret|api[ _-]?key|bearer";
/**
 * The last character of a value: sentence punctuation after a value is not part of it (`password: X.`,
 * `(token=X)`), so one secret gets one placeholder however the sentence around it goes on.
 */
const VALUE_END = `[^\\s"'&,;<>\`\\\\.:!?)\\]]`;
/**
 * What a command after a value looks like, after `&`, `,`, `;` or `|`: a word with more after it on its line (`curl …`,
 * `w x`), maybe straight after it (`curl${IFS}…`, `curl$IFS…`, `reboot)`, `base64|sh`, `sort<x`); a word before `;`,
 * `&`, `&&` or `;;` that ends its line or has a command after it (`reboot;`, `reboot;echo …`, `reboot&&echo …`); a word
 * with quotes or an escape inside it (`cu''rl`, `c\url`); or a command led by a symbol: a substitution or a variable
 * (`$(…)`, `$SHELL`, `${IFS}`, `$'…'`), a subshell or a group (`(…)`, `{ …; }`) or a path (`./run.sh`, `../bin/x`,
 * `/bin/sh`, `~/x.sh`). A tail that runs to the end of the line, a lone word included (`TOKEN=<value>|sh`,
 * `TOKEN=<value>;make`), is part of the value, as a password's tail would be.
 */
const COMMAND_ENDS =
  String.raw`[A-Za-z_][A-Za-z0-9_.-]{1,40}(?:[ \t|<>${"`"})]|\\t|\$[{(A-Za-z_]` +
  String.raw`|[;&]{1,2}(?:[ \t]|(?![^\n])|[A-Za-z_][A-Za-z0-9_.-]{0,40}[ \t]))` +
  String.raw`|[A-Za-z][A-Za-z0-9_.-]{0,40}(?:['"]{1,2}[A-Za-z]|\\(?![nrtbf]|u[0-9A-Fa-f]{4})[A-Za-z])` +
  String.raw`|[A-Za-z_](?:[ \t]|\\t)|\$[(A-Za-z_{'"]|\(|\{[ \t]|\.\.?/|/[A-Za-z]|~/`;
/**
 * What ends an unquoted value at `|`: a command (`COMMAND_ENDS`), a word led by a digit before a space (`|7z x`), or a
 * brace list (`|{curl,…}`).
 */
const PIPE_ENDS = COMMAND_ENDS + String.raw`|[0-9][A-Za-z0-9_.-]{0,40}(?:[ \t]|\\t)|\{[^\s,{}|]{1,40},`;
/**
 * What ends an unquoted value at `&`, `,` or `;`: an HTML entity after `&` (`&amp;`, `&quot;`, `&#39;`), another key,
 * maybe with spaces in its name or led by a digit or a symbol (`&page=2`, `,b=2`, `;Initial Catalog=y`, `&ids[]=1`,
 * `&9x=1`), a command (`COMMAND_ENDS`), a word straight before `(` or `{` (`;next()`), `(` or `{` (`;(…)`, `;{…}`), or
 * a comment (`;#`). A tail that runs to the end of the line or of the text, or starts with a digit, is part of the
 * value (`password=<value>&3`, an `.env` line `PASSWORD=<value>&<rest>`).
 */
const SEPARATOR_ENDS =
  String.raw`(?<=&)(?:[A-Za-z]{2,8}|#[xX]?[0-9A-Fa-f]{1,6});` +
  String.raw`|[A-Za-z_\[%-][A-Za-z0-9_.\[\]%-]{0,40}(?: [A-Za-z][A-Za-z0-9_.-]{0,20}){0,3}[=:]` +
  String.raw`|[0-9][A-Za-z0-9_.\[\]%-]{0,40}=` +
  String.raw`|[A-Za-z_][A-Za-z0-9_.-]{1,40}[({]|[({]|(?<=;)#|` +
  COMMAND_ENDS;
/**
 * `|` inside an unquoted value: part of it (`password=<value>|<rest>`) unless what follows is a space, the end, a quote
 * or `PIPE_ENDS`, so a pipe into a command stays visible (`TOKEN=<value>|curl …|sh`). Unlike after `&`, `,` or `;`, a
 * key or a word straight before `(` or `{` does not end it, as `|` is common in generated passwords. A value never ends
 * in `|`, so `||` or `|&` before a command ends it too (`TOKEN=<value>||curl …`).
 */
const PIPE_CHAR = `\\|(?=[^\\s"'<>\`\\\\])(?!${PIPE_ENDS})`;
/**
 * A character of an unquoted value after a key. `&`, `,` and `;` end the value before a space, the end, a quote, `&&`
 * or `;;`, or `SEPARATOR_ENDS`, and after code's closing bracket (`getToken();`); anywhere else they are part of it
 * (`password=<value>&<rest>`, `password=<value>,;<rest>`). `|` ends it where `PIPE_CHAR` says, and a command
 * substitution `$(` always does (`TOKEN=<value>$(…)`); a `$` before anything else is part of it (`pa$sword`).
 */
const VALUE_CHAR = `(?:[^\\s"'&,;<>\`\\\\|$]|\\$(?!\\()|${PIPE_CHAR}|(?<![)\\]])[&,;](?=[^\\s"'<>\`\\\\])(?!(?<=&)&|(?<=;);|${SEPARATOR_ENDS}))`;
/**
 * The last character of an unquoted value: not a pipe and not the `$` of a command substitution, so the command after
 * the value is whole (`TOKEN=<value>$(…)`).
 */
const UNQUOTED_END = `(?!\\||\\$\\()${VALUE_END}`;
/**
 * After an opening quote that does not close before a space (`password='<value>|<rest> …`), where a shell reads `|` as
 * a character: `|` is part of the value, the rest as in `VALUE_CHAR`.
 */
const QUOTED_RUN_CHAR = `(?:[^\\s"'&,;<>\`\\\\$]|\\$(?!\\()|(?<![)\\]])[&,;](?=[^\\s"'<>\`\\\\])(?!(?<=&)&|(?<=;);|${SEPARATOR_ENDS}))`;
const QUOTED_RUN_END = `(?!\\$\\()${VALUE_END}`;
/**
 * In a link's query, where the key follows `?`, `&` or `#`, `&` always ends the value (`?token=X&debug`): the value
 * there, from its first character.
 */
const QUERY_VALUE_CHAR = `(?:[^\\s"'&,;<>\`\\\\|$]|\\$(?!\\()|${PIPE_CHAR}|(?<![)\\]])[,;](?=[^\\s"'&<>\`\\\\])(?!(?<=;);|${SEPARATOR_ENDS}))`;
/**
 * The rest of a quoted value after its first character: in single quotes anything up to the closing quote; in double
 * quotes, where a shell runs a command substitution, not `$(` (`password="<value>;$(…)"` keeps the command visible).
 */
const SQ_CHAR = `[^\\s"'<>\`\\\\]`;
const DQ_CHAR = `(?:[^\\s"'<>\`\\\\$]|\\$(?!\\())`;
/**
 * A quoted value with a space or a tab in it (`password='correct horse battery staple'`), from its first character,
 * `lead`, to the matching quote: eight to 200 characters, spaces included. In double quotes it stops before `$(`, so a
 * command substitution stays visible.
 */
const quotedPhrase = (lead: string) =>
  `(?:(?<=')(?=[^'\\\\\\n]{0,199}[ \\t])${lead}[^'\\\\\\n]{7,199}(?=')` +
  `|(?<=")(?=[^"\\\\\\n]{0,199}[ \\t])${lead}(?:[^"\\\\\\n$]|\\$(?!\\()){7,199}(?=\\\\{0,8}"))`;
/**
 * A value in angle brackets after a credential key (`api_key: "<value>"`): docs write a placeholder that way, so the
 * inside is a value only when it is not plain words, maybe with a short number (`<your-password>`, `<api key here>`,
 * `<your_api_key_1>`), or a token cut short with an ellipsis.
 */
const ANGLE_WORDS = /^[A-Za-z]+(?:[ _.-]+(?:[A-Za-z]+|[0-9]{1,2}))*$/;
/**
 * Digits that start a value: up to five, then the value's end (a space, a quote, a backslash, `/` or the end, maybe
 * after up to eight characters of trailing punctuation or separators), are a port or a count (`x.token:8443/`,
 * `password=1234`), not a value. Digits with more of the value after them, after any symbol, are a value
 * (`password=12|<rest>`, `token: 99#<rest>`).
 */
const NOT_A_PORT = `(?![0-9]{1,5}(?:/|[.:!?)\\],;&]{0,8}(?![^\\s"'<>\`\\\\])))`;
const QUERY_VALUE = new RegExp(
  `[\\s\\S](?:${QUERY_VALUE_CHAR}{6,}${UNQUOTED_END}|${QUERY_VALUE_CHAR}{5}${UNQUOTED_END}(?=[.:!?)\\]]))`,
  "y",
);
/**
 * A prose value: up to 200 characters without spaces or quotes; trailing punctuation is not part of it. Unquoted, it
 * ends at `&`, `,`, `;` and `|` where an unquoted value after a key does (`token: <value>|curl …`, `password:
 * <value>;curl …`); after a quote, they are part of it.
 */
const PROSE_CHAR = `(?:[^\\s"'\`⟦⟧$<>\\\\|&,;]|${PIPE_CHAR}|(?<![)\\]])[&,;](?=[^\\s"'<>\`\\\\])(?!(?<=&)&|(?<=;);|${SEPARATOR_ENDS}))`;
const PROSE_VALUE = `["'\`]?(?![0-9]{1,5}(?![0-9A-Za-z]))(?<v>(?<=["'\`])[^\\s"'\`⟦⟧$<>\\\\]{5,199}[^\\s"'\`⟦⟧$<>\\\\.,;:!?)\\]]|(?<!["'\`])${PROSE_CHAR}{5,199}[^\\s"'\`⟦⟧$<>\\\\.,;:!?)\\]|&])`;
/**
 * Words, not secrets: one or more words with at most a capital first letter, maybe hyphenated (`required`,
 * `Read-only`, `ENABLED`), an identifier (`accessToken`, `GITHUB_TOKEN`), or a hyphenated name with two or
 * more plain words in it (`gpt-4o-mini`, `min-length-12`).
 */
const ORDINARY_WORD = /^(?:[A-Za-z][a-z]*(?:-[A-Za-z][a-z]*)*|[A-Z]+|[a-z]+(?:[A-Z][a-z]+)+|[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)$/;
const isOrdinary = (v: string) => ORDINARY_WORD.test(v) || v.split("-").filter((p) => /^[a-z]{2,}$/.test(p)).length >= 2;
/**
 * What a sentence names: paths, URLs, masks and templates, code, dates, hex addresses, key fingerprints,
 * email addresses, host and file names (a host may carry a port and a path) and relative paths to a file.
 */
const NAMED_THING =
  /^[/~.*{\[(]|:\/\/|\(|^[0-9]{4}-[0-9]{2}-[0-9]{2}|^0x[0-9a-fA-F]{40}$|^(?:SHA256|MD5):|^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}$|^[a-z0-9_-]+(?:\.[a-z0-9_-]+)*\.[a-z]{2,24}(?::[0-9]{1,5})?(?:\/[A-Za-z0-9._~%\/-]*)?$|^(?:[A-Za-z0-9_.-]+\/)+[A-Za-z0-9_-]+\.[a-z0-9]{1,8}$/;

/**
 * One part of a name in code, read as a word (`token_data`, `getSecret`, `JSON`, `oauth2`, `b64decode`): lower, camel,
 * Pascal or upper case, maybe after `_`, with digits at its end or one short run before more letters.
 */
const CODE_PART = String.raw`_?(?:[a-z]+(?:[0-9]{1,3}[a-z]{3,}|[0-9]*)(?:_[a-z]+[0-9]*)*|[a-z]+[0-9]*(?:[A-Z][a-z]+[0-9]*)+|[A-Z][a-z]+[0-9]*(?:[A-Z][a-z]+[0-9]*)*|[A-Z]+[0-9]*(?:_[A-Z]+[0-9]*)*)`;
/** A name, maybe dotted, called with no or one bare argument, or subscripted with a small number. */
const CODE_CHAIN = String.raw`${CODE_PART}(?:\.${CODE_PART}|\(\)|\([a-z_]{1,20}\)|\[[0-9]{1,4}\])*`;
/**
 * A dotted name whose every part reads as a word of up to 32 characters with no run of four digits (`config.token`,
 * `process.env.TOKEN`).
 */
const DOTTED_PART = String.raw`(?=[A-Za-z0-9_]{1,32}(?![A-Za-z0-9_]))(?![A-Za-z0-9_]{0,28}[0-9]{4})${CODE_PART}`;
const DOTTED_NAME = String.raw`${DOTTED_PART}(?:\.${DOTTED_PART})+`;
/**
 * Code that reads a secret from where it is kept, cut where its quoted argument starts: `token_data[` in
 * `access_token = token_data['access_token']`, `os.environ[`, `creds.get(`, `getpass(`, `resp.json()[`. A name, maybe
 * dotted, called or subscripted, that ends in an open bracket or parenthesis, or a call whose one argument is another
 * such read (`base64.b64decode(os.environ[`) or a dotted name (`b64decode(config.secret`). A random value that happens
 * to end in a bracket is still a value.
 */
const CODE_READ = new RegExp(String.raw`^(?:${CODE_CHAIN}(?:[\[(]|\((?:${CODE_CHAIN}[\[(]|${DOTTED_NAME}\)?)))$`);
/**
 * A token file read by known calls: nested three or four deep (`json.load(open(os.path.expanduser(`), under a name with
 * no digits in one case (`json.load(open(TOKEN_FILE))[`, `json.loads(p.read_text())[`, `open(path).read().strip(`), or
 * from the home folder (`json.loads((Path.home()/`, cut where the path's first quoted part starts). Any other words
 * nested three deep are a value.
 */
const FILE_CALL = String.raw`(?:json\.loads?|open|os\.path\.(?:expanduser|expandvars|join)|(?:pathlib\.)?Path)\(`;
const FILE_NAME = String.raw`(?:[a-z_]{1,30}|[A-Z_]{1,30})`;
const FILE_READ = new RegExp(
  String.raw`^(?:(?:${FILE_CALL}){3,4}|(?:json\.loads?\()?(?:open\(${FILE_NAME}\)(?:\.read\(\))?|(?:(?:pathlib\.)?Path\(${FILE_NAME}\)|${FILE_NAME})\.read_text\(\))\)?(?:\[|\.get\(|\.strip\(\)?)?|(?:json\.loads?\()?(?:open\()?\(?(?:pathlib\.)?Path\.home\((?:\)/?)?)$`,
);
/**
 * A call whose one argument is a bare lower-case name, cut before its closing parenthesis or a comma (`os.getenv(name`,
 * `load_token(path`, `getattr(settings`). It is code only when the name called reads as code (`isCodeRead`): dotted,
 * with `_` or a capital, or called or subscripted itself, or one of `CODE_READERS`. `hunter(abc)` and
 * `mysecret(pw_2024)` are values.
 */
const CODE_NAME_ARG_READ = new RegExp(String.raw`^(?:${CODE_CHAIN}\([a-z_][a-z0-9_]{0,29})$`);
const CODE_READERS = new Set("input getattr getenv getpass open read load get".split(" "));
/**
 * A dotted name called with a keyword before a quoted argument (`getpass.getpass(prompt=`) or subscripted with a
 * number of one or two digits (`sys.argv[1`, its `]` left out as punctuation). Only a dotted name counts
 * (`isCodeRead`): `qwerty[99]` and `monkey(prompt='x')` are values.
 */
const CODE_ARG_READ = new RegExp(String.raw`^(?:${CODE_CHAIN}(?:\[[0-9]{1,2}\]?|\([a-z_][a-z0-9_]{0,29}=))$`);
/**
 * A plain attribute read is code only from one of these receivers (`self.token`, `config.token`), or when it reads a
 * credential field (`resp.access_token`); `correct.horse.battery.staple` is a value.
 */
const CODE_RECEIVERS = new Set(
  "self cls this args opts options config cfg conf settings env process os creds credentials secrets params ctx app request".split(" "),
);
const DOTTED_READ = new RegExp(`^(?:${DOTTED_NAME})$`);
/**
 * Whether `v` is code that reads a secret from somewhere: called or subscripted and cut where its quoted argument
 * starts (`CODE_READ`), a dotted name with a simple argument (`CODE_ARG_READ`), a call on a bare name
 * (`CODE_NAME_ARG_READ`), or a plain attribute read from a known receiver or of a credential field (`config.token`).
 */
const isCodeRead = (v: string): boolean => {
  if (CODE_READ.test(v) || FILE_READ.test(v)) return true;
  if (v.includes(".") && CODE_ARG_READ.test(v)) return true;
  if (CODE_NAME_ARG_READ.test(v)) {
    const callee = v.slice(0, v.lastIndexOf("("));
    if (/[._A-Z(\[]/.test(callee) || CODE_READERS.has(callee)) return true;
  }
  if (!DOTTED_READ.test(v)) return false;
  const parts = v.split(".");
  return CODE_RECEIVERS.has(parts[0]) || CREDENTIAL_FIELD.test(parts[parts.length - 1]);
};

/**
 * Not a key's value: a URL (the URL rule takes any password inside it and the host stays) or the name of
 * an environment variable (`token: GITHUB_TOKEN`).
 */
const keyValue = (v: string) => !v.includes("://") && !/^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/.test(v);
/**
 * A credential field's name, as docs, templates and code write it (`api_secret`, `your_api_key`, `apiSecret`,
 * `YOUR_TOKEN_HERE`): words with no digits, lower or upper case joined by `_` or `-`, or camel case with each part
 * three or more letters. `namesAField` also wants it to end in a credential word, maybe before `here`.
 */
const FIELD_NAME_VALUE = /^(?:[a-z]{2,}(?:[_-][a-z]+)*|[A-Z]{2,}(?:[_-][A-Z]+)*|[a-z]{2,}(?:[A-Z][a-z]{2,})+|(?:[A-Z][a-z]{2,}){2,})$/;
/** A placeholder that masks a value (`xxxxxxxx`), and a short lower-case word (`changeme`, `required`, `basic`). */
const PLACEHOLDER_VALUE = /^x{3,}$/i;
const SHORT_WORD = /^[a-z]{1,12}$/;
/**
 * A value that stands in for a secret rather than being one, under any key: the word REDACTED (maybe in brackets), or a
 * mask of three or more `*`, `•` or `·`. A run of another symbol, letter or digit may be a password (`!!!!!!!!`).
 */
const REDACTED_WORD = /^[(\[<{]?redacted[)\]>}]?$/i;
const MASK_RUN = /^([*•·])\1{2,}$/;
/**
 * A key or cue word that names a password (`password`, `db_pass`, `passphrase`, `pwd`, `pin`): its value is what a
 * person typed, so neither a short value before an ellipsis nor a phrase is read as a stand-in under it.
 */
const PASSWORD_KEY = /pass|pwd|(?<![a-z])pin(?![a-z])/i;
/**
 * A quoted string's content from where a value starts to the closing quote (escaped or not), and a token cut short
 * with an ellipsis, as docs abridge one: up to ten token characters, then `...`, `…`, `<...>` or `[...]`
 * (`ya29.a0...`, `1//0g…`). A longer start, or a symbol other than `. _ / + -` in it, may be the secret itself.
 */
const QUOTED_REST = /(?<=["'])[^"'\\\n]{1,200}(?=\\{0,8}["'])/y;
const ELIDED = /^[A-Za-z0-9._/+-]{0,10}(?:\.{3}|…|<(?:\.{3}|…)>|\[(?:\.{3}|…)\])$/;
/**
 * A phrase that says what a token or key is (`short-lived token`, `your api key`, `paste your key here`): two to four
 * plain words (letters, maybe hyphenated, or a short number), no run of twelve or more token characters, and either up
 * to three words ending in a credential noun or a placeholder word with a credential noun anywhere in it.
 */
const TOKEN_RUN = /[A-Za-z0-9_+/=.~-]{12}/;
const PLAIN_WORD = /^[(\[<{"'~*]*(?:[A-Za-z][A-Za-z'’-]*|[0-9]{1,4})[)\]>}",.;:!?*]*$/;
const CREDENTIAL_NOUNS = new Set("token tokens key keys secret secrets credential credentials".split(" "));
const PLACEHOLDER_WORDS = new Set("your here example placeholder".split(" "));
/** Plainly a stand-in for a secret under any key: the word REDACTED or a mask (`********`). */
const standsIn = (v: string): boolean => REDACTED_WORD.test(v) || MASK_RUN.test(v);
/** A phrase that says what a token or key is rather than being one (`CREDENTIAL_NOUNS`). */
const describesACredential = (v: string): boolean => {
  const words = v.split(/\s+/).filter((w) => w !== "");
  if (words.length < 2 || words.length > 4 || TOKEN_RUN.test(v)) return false;
  if (!words.every((w) => PLAIN_WORD.test(w))) return false;
  const names = words.map((w) => w.toLowerCase().replace(/[^a-z0-9'’-]/g, ""));
  if (names.length <= 3 && CREDENTIAL_NOUNS.has(names[names.length - 1])) return true;
  return names.some((n) => PLACEHOLDER_WORDS.has(n)) && names.some((n) => CREDENTIAL_NOUNS.has(n));
};
/**
 * Whether the value at `start`-`end`, after the key or cue word at `keyStart`, opens a quoted string that as a whole
 * stands in for a secret: REDACTED or a mask under any key; under a key that does not name a password, also a token
 * cut short with an ellipsis (`"access_token": "ya29.a0..."`) or a phrase that says what it is (`"short-lived token"`).
 * An unquoted value before an ellipsis ("the password is hunter2...") is still a value.
 */
const quotedStandIn = (text: string, keyStart: number, start: number, end: number): boolean => {
  QUOTED_REST.lastIndex = start;
  const m = QUOTED_REST.exec(text);
  if (!m || end > start + m[0].length) return false;
  const v = m[0];
  if (standsIn(v)) return true;
  if (PASSWORD_KEY.test(text.slice(keyStart, start))) return false;
  return ELIDED.test(v) || describesACredential(v);
};
/**
 * Plainly not a secret in text: a credential field's name or a placeholder for one (`api_key:api_secret` in docs,
 * `password: your_password`, `token: xxxxxxxx`), or a short lower-case word of three or more different letters
 * (`password=changeme`). A value with a digit, mixed case or a symbol, a longer word, and a run of one letter are still
 * values. A parsed object's value under a credential key is still replaced whole.
 */
const namesAField = (v: string): boolean => {
  if (PLACEHOLDER_VALUE.test(v) || (SHORT_WORD.test(v) && new Set(v).size >= 3)) return true;
  if (v.length > 40 || !FIELD_NAME_VALUE.test(v)) return false;
  return CREDENTIAL_FIELD.test(v.replace(/[_-]?here$/i, ""));
};
/** A value after a key in text: a key's value that does not name a field or stand in for a secret. */
const textKeyValue = (v: string) => keyValue(v) && !namesAField(v) && !standsIn(v);
/**
 * An unquoted value after a key: also not code that reads the secret from somewhere (`token = creds.get('token')`,
 * cut where its quoted argument starts). A quoted value or one under an object key is whole, so it is never code cut
 * short.
 */
const unquotedKeyValue = (v: string) => textKeyValue(v) && !isCodeRead(v);
/**
 * An upper-case name with a credential word inside it names many things; only a long value counts, and not code that
 * reads the secret from somewhere (`MY_SECRET_TOKEN = config.token`), as after any other key.
 */
const innerKeyValue = (v: string) => v.length >= 12 && textKeyValue(v) && !isCodeRead(v);
/** The same name with a quoted value: a quoted value is whole, so one shaped like code is still a value. */
const innerQuotedValue = (v: string) => v.length >= 12 && textKeyValue(v);
/** A quoted value with spaces after a credential key: as `textKeyValue`. */
const phraseKeyValue = (v: string) => textKeyValue(v);
/** A quoted value with spaces after an upper-case name with a credential word inside it: as `innerQuotedValue`. */
const innerPhraseValue = (v: string) => innerQuotedValue(v);
/** A quoted key's name, its closing quote (maybe escaped) and its `=` or `:`. */
const QUOTED_KEY = /^[A-Za-z0-9_.-]{1,80}\\{0,8}(["'])\s*[=:]/;
/** How many backslashes, up to eight, come straight before `at`. */
const escapesBefore = (text: string, at: number): number => {
  let n = 0;
  while (n < 8 && at - n > 0 && text[at - n - 1] === "\\") n++;
  return n;
};
/**
 * Whether the key at `keyStart` sits inside a string opened before it that the quote at `quoteAt`, after its `=` or
 * `:`, closes (`'NOTION_API_KEY='` in code): the same quote, escaped the same way. Then the quote does not open a
 * value. A quoted key (`'password': '…'`) is not inside a string.
 */
const keyInAString = (text: string, keyStart: number, quoteAt: number): boolean => {
  let i = keyStart;
  while (i > 0 && keyStart - i < 80 && /[A-Za-z0-9_.-]/.test(text[i - 1])) i--;
  if (i === 0 || !`"'`.includes(text[i - 1]) || text[quoteAt] !== text[i - 1]) return false;
  if (escapesBefore(text, i - 1) !== escapesBefore(text, quoteAt)) return false;
  const quoted = QUOTED_KEY.exec(text.slice(i, i + 120));
  return quoted === null || quoted[1] !== text[i - 1];
};
/** The inside of `"<…>"` after a credential key: a key's value that is not plain words or a token cut short. */
const angleValue = (v: string) => textKeyValue(v) && !ANGLE_WORDS.test(v) && !ELIDED.test(v);
/** After "password is" or "token:": six or more characters that are not words, a number or code that reads one. */
const statedValue = (v: string) =>
  v.length >= 6 && !isOrdinary(v) && !/^[0-9]+$/.test(v) && !NAMED_THING.test(v) && !isCodeRead(v) && !namesAField(v) && !standsIn(v);
/** Straight after a cue word ("backup key X"): twelve or more characters with letters and digits. */
const bareValue = (v: string) =>
  v.length >= 12 && /[A-Za-z]/.test(v) && /[0-9]/.test(v) && !isOrdinary(v) && !NAMED_THING.test(v);
/**
 * The checks of the key and sentence rules, whose quoted values may stand in for a secret (`quotedStandIn`). A
 * command-line value is what the command runs with, so the flag rules are not among them.
 */
const STAND_IN_CHECKS = new Set<(v: string) => boolean>([
  unquotedKeyValue,
  textKeyValue,
  innerKeyValue,
  innerQuotedValue,
  phraseKeyValue,
  innerPhraseValue,
  statedValue,
]);
/** The checks of the rules that read a quote after a key's `=` or `:` as opening a value (`keyInAString`). */
const OPENING_QUOTE_CHECKS = new Set<(v: string) => boolean>([phraseKeyValue, innerPhraseValue, angleValue]);
/** The checks of the rules whose unquoted value may hold `&` (`VALUE_CHAR`). */
const UNQUOTED_CHECKS = new Set<(v: string) => boolean>([unquotedKeyValue, innerKeyValue]);
/**
 * Where the value at `start`-`end` ends when its key, at `keyStart`, is in a link's query (follows `?`, `&` or `#`):
 * at its first `&`. null when what is left is too short to be a value.
 */
const queryValueEnd = (text: string, keyStart: number, start: number, end: number): number | null => {
  if (keyStart === 0 || !"?&#".includes(text[keyStart - 1]) || !text.slice(start, end).includes("&")) return end;
  QUERY_VALUE.lastIndex = start;
  const m = QUERY_VALUE.exec(text);
  return m ? start + m[0].length : null;
};

/**
 * A command-line value: not a variable reference (`$DB_PASSWORD`) and not something a sentence names (a path,
 * URL, mask or template), so `--secret-file PATH` keeps its path.
 */
const flagValue = (v: string) => !v.startsWith("$") && !NAMED_THING.test(v);
/**
 * After a flag with a suffix, which often names a setting (`--token-ttl 3600`, `--auth-type basic`,
 * `--password-file secrets/db`): also not a word, a number or a path.
 */
const suffixedFlagValue = (v: string) => flagValue(v) && !isOrdinary(v) && !/^[0-9]+$/.test(v) && !/[/\\]/.test(v);
/**
 * After a MySQL client's `-p`: also not a word or a port mapping, which belong to another command on the line
 * (`find / -name mysql -prune`, `docker run --name mysql -p3306:3306`).
 */
const mysqlPassword = (v: string) => flagValue(v) && !isOrdinary(v) && !/^[0-9]{1,5}:[0-9]/.test(v);
/**
 * A command-line value, without its quotes: quoted, up to 256 characters (plain, or with escaped quotes as in a
 * JSON-encoded result), or bare up to a quote or the end of the command. A bare value keeps an escaped
 * character but ends at an escaped quote, newline or tab, so the JSON around it stays, and its trailing punctuation is
 * not part of it (`--password <value>.`), unless the value counts only with it (`mysql -pchangeme!`, a word that the
 * punctuation makes a password); a quoted value keeps all of it.
 */
const FLAG_VALUE = `(?:\\\\?["'])?(?<v>(?!⟦)(?:(?<=\\\\")[^"\\\\]{1,256}(?=\\\\")|(?<=")(?<!\\\\")(?:[^"\\\\]|\\\\.){1,256}(?=")|(?<=')(?:[^'\\\\]|\\\\.){1,256}(?=')|(?<![\\\\"'])[^\\s;|&⟦"'\\\\-](?:(?:[^\\s;|&"'\\\\]|\\\\[^\\s"nrt])*(?:[^\\s;|&"'\\\\.:!?)\\]]|\\\\[^\\s"nrt]))?))(?=(?<t>[.:!?)\\]]*))`;

/**
 * "password is X", "the password is now X", "the token for prod: X". The words between cue and value stay
 * inside one clause and one quoted string and never reach into a placeholder; a cue inside a path, host or
 * name (`/token:8443`, `x.secret`) does not count.
 */
const proseStated = (cues: string) =>
  new RegExp(
    `(?<![A-Za-z0-9_/.⟦-])(?:${cues})(?![A-Za-z0-9_])[^\\n:.;=\"'\`⟦]{0,40}?` +
      `(?:\\s(?:is|was)(?:\\s+(?:now|still|currently|set\\s+to|changed\\s+to))?\\s+|:[ \\t]*)${PROSE_VALUE}`,
    "gi",
  );
/**
 * "the password changed, it's now X", "the token was rotated and it is now X": a second clause of the sentence
 * states the value. The words before it stay inside the sentence, as in "password is X".
 */
const proseRestated = (cues: string) =>
  new RegExp(
    `(?<![A-Za-z0-9_/.⟦-])(?:${cues})(?![A-Za-z0-9_])[^\\n:.;=\"'\`⟦]{0,40}?` +
      `(?:,|\\s+and)\\s+it(?:(?:['’]|\\\\{1,8}u2019)s|\\s+(?:is|was))(?:\\s+(?:now|still|currently|set\\s+to|changed\\s+to))?\\s+${PROSE_VALUE}`,
    "gi",
  );
/** "gateway token X", "secret X". */
const proseBare = (cues: string) => new RegExp(`(?<![A-Za-z0-9_/.⟦-])(?:${cues})[ \\t]+${PROSE_VALUE}`, "gi");

/**
 * Kinds name a value's own shape (`github`, `jwt`, `private_key`). Every rule that finds a value by its
 * context (a key, a header, a sentence, a URL) says `credential`, so one value gets one placeholder
 * whichever rule found it. A shape starts and ends where no ASCII letter, digit or `_` is next to it
 * (`(?<![A-Za-z0-9_])`, `(?![A-Za-z0-9_])`), spelt out as the Hermes plugin spells it: a letter in another script
 * (`密钥AKIA…`, `éAKIA…é`) is a boundary on both hosts.
 */
const SHAPES: Shape[] = [
  {
    // The whole block up to its END line, whatever the body holds (escaped `\n` in a JSON-encoded result,
    // PGP armour headers); a block cut off before its END line runs over the base64 body. The body never
    // holds a run of five dashes, so the search for END stops at the next armour line.
    kind: "private_key",
    re: /-----BEGIN [A-Z ]{0,40}PRIVATE KEY(?: BLOCK)?-----(?:(?:[^-]|-(?!----)){0,8000}-----END [A-Z ]{0,40}PRIVATE KEY(?: BLOCK)?-----|[A-Za-z0-9+/=\\\r\n \t]{0,8000})/g,
  },
  { kind: "jwt", re: /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g },
  { kind: "openai", re: /sk-(?:proj|svcacct|admin|live)-[A-Za-z0-9_-]{8,}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}/g },
  { kind: "anthropic", re: /sk-ant-[A-Za-z0-9_-]{10,}/g },
  { kind: "github", re: /gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}/g },
  { kind: "gitlab", re: /glpat-[A-Za-z0-9_-]{20,}/g },
  { kind: "slack", re: /xox[baprs]-[A-Za-z0-9-]{10,}|xoxe(?:\.xox[bp])?-\d-[A-Za-z0-9]+|xapp-\d-[A-Za-z0-9-]+/gi },
  { kind: "slack_webhook", re: /https:\/\/hooks\.slack\.com\/(?:services|workflows|triggers)\/[A-Za-z0-9+/_-]+/g },
  { kind: "discord_webhook", re: /https:\/\/(?:canary\.|ptb\.)?discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]+/g },
  {
    // A Telegram bot token, also straight after `/bot` in the Bot API link (`api.telegram.org/bot<token>/sendMessage`);
    // the host, `/bot` and the method stay.
    kind: "telegram",
    re: /(?:(?<![A-Za-z0-9_])|(?<=\\[nrt])|(?<=\/bot))[0-9]{5,16}:A[A-Za-z0-9_-]{34}(?![A-Za-z0-9_-])/g,
  },
  { kind: "npm", re: /(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9_])/g },
  { kind: "aws_access_key", re: /(?<![A-Za-z0-9_])(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}(?![A-Za-z0-9_])/g },
  { kind: "google_api_key", re: /AIza[0-9A-Za-z_-]{35}/g },
  { kind: "stripe", re: /(?<![A-Za-z0-9_])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}/g },
  { kind: "huggingface", re: /(?<![A-Za-z0-9_])hf_[A-Za-z0-9]{20,}/g },
  { kind: "groq", re: /(?<![A-Za-z0-9_])gsk_[A-Za-z0-9]{20,}/g },
  {
    kind: "credential",
    re: new RegExp(`(?:authorization["']?[ \\t]*[:=][ \\t]*["']?)?bearer[ \\t]+(?<v>(?=[^\\s"'⟦\\\\][^\\s"'\\\\]{19})[^\\s"'⟦\\\\](?:[^\\s"'\\\\]*${VALUE_END})?)`, "gi"),
    group: "v",
  },
  {
    // The password in `scheme://user:PASS@host` (the user may be empty, the password may hold `@`); user
    // and host stay. A host name and port before a list or a fragment (`cache.test:6379,admin@…`) hold
    // no password.
    kind: "credential",
    re: /(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{0,30}:\/\/(?!(?:[A-Za-z0-9-]{1,63}\.){1,10}[A-Za-z]{2,24}:[0-9]{1,5}[,;#])[^\s/?#@:"'<>\\⟦]{0,256}:(?<v>[^\s/?@"'<>\\⟦$*{][^\s/?"'<>\\]{0,255})@/g,
    group: "v",
  },
  {
    // A private calendar feed: `…/private-<token>/basic.ics`.
    kind: "credential",
    re: /\/private-(?<v>[A-Za-z0-9]{16,128})(?![A-Za-z0-9])/g,
    group: "v",
    check: (v) => /[0-9]/.test(v),
  },
  {
    // `--password x`, `--api-key=x`, `--token "x"`.
    kind: "credential",
    re: new RegExp(`--(?:pass(?:wd|word)?|secret|token|api[_-]?key|auth(?:entication)?(?:-?token)?|credential)(?:\\s*=\\s*|\\s+)${FLAG_VALUE}`, "gi"),
    group: "v",
    check: flagValue,
  },
  {
    // `--token-value x`. After a suffixed flag a path, URL or setting stays (`--secret-file /etc/app/x`,
    // `--token-url https://…`, `--token-ttl 3600`).
    kind: "credential",
    re: new RegExp(`--(?:pass(?:wd|word)?|secret|token|api[_-]?key|auth(?:entication)?(?:-?token)?|credential)-\\w+(?:\\s*=\\s*|\\s+)${FLAG_VALUE}`, "gi"),
    group: "v",
    check: suffixedFlagValue,
  },
  {
    // `mysql -pX`: MySQL and MariaDB clients take a password only attached to `-p`. The client is a command
    // word (not a directory such as `/var/lib/mysql`, unless under a `bin/`), and the search stops at the end
    // of its command, an escaped newline included.
    kind: "credential",
    re: new RegExp(`(?:(?<![^\\s;|&(\`"'])|(?<=bin/)|(?<=\\\\[nt]))(?:mysql[a-z]{0,8}|mariadb(?:-?[a-z]{1,8})?)(?![\\w.-])[^\\n;|&\\\\]{0,200}?\\s-p${FLAG_VALUE}`, "g"),
    group: "v",
    check: mysqlPassword,
  },
  {
    // `sshpass -p X`, after any of sshpass's own options; a `-p` in the command it runs is not its.
    kind: "credential",
    re: new RegExp(`(?<![\\w-])sshpass(?:\\s+-[fdP][ \\t]*[^\\s-]\\S*|\\s+-[ehvV]){0,4}\\s+-p[ \\t]*${FLAG_VALUE}`, "g"),
    group: "v",
    check: flagValue,
  },
  {
    // `GITHUB_TOKEN=x`, `"api_key": "x"`, `?token=x`. Values that are variable references or masks stay.
    // Quotes may be escaped (JSON inside a JSON-encoded result), and a value ends at a backslash, so an
    // escaped and a plain copy of one value get the same placeholder. Trailing punctuation stays outside, and
    // `&`, `,` and `;` end the value only where `VALUE_CHAR` says (`password=<value>&3` is one value), and so do
    // `|` and `$(`.
    kind: "credential",
    re: new RegExp(
      `${CREDENTIAL_KEY}\\\\?["']?\\s*[=:]\\s*\\\\?["']?` +
        `${NOT_A_PORT}(?<v>(?<=["'])[^\\s"'⟦$*{[<%&,;\`\\\\](?:${QUOTED_RUN_CHAR}{6,}${QUOTED_RUN_END}|${QUOTED_RUN_CHAR}{5}${QUOTED_RUN_END}(?=[.:!?)\\]]))|(?<!["'])(?:[^\\s"'⟦$*{[<%&,;\`\\\\|]|${PIPE_CHAR})(?:${VALUE_CHAR}{6,}${UNQUOTED_END}|${VALUE_CHAR}{5}${UNQUOTED_END}(?=[.:!?)\\]])))`,
      "gi",
    ),
    group: "v",
    check: unquotedKeyValue,
  },
  {
    // `PASSWORD="x!"`: a quoted value is all of it up to its closing quote, trailing punctuation included,
    // as in a JSON pair or under an object key, and so are `&`, `,` and `;` (`PASSWORD='a&b;c'`).
    kind: "credential",
    re: new RegExp(
      `${CREDENTIAL_KEY}\\\\?["']?\\s*[=:]\\s*\\\\?["']` +
        `${NOT_A_PORT}(?<v>[^\\s"'⟦$*{[<%&,;\`\\\\](?:(?<='.)${SQ_CHAR}{7,}|${DQ_CHAR}{7,}))(?=\\\\?["'])`,
      "gi",
    ),
    group: "v",
    check: textKeyValue,
  },
  {
    // `"password": "words, & symbols"`: in a JSON pair the whole quoted string is the value.
    kind: "credential",
    re: new RegExp(`${CREDENTIAL_KEY}\\\\?["']\\s*:\\s*\\\\?"(?<v>[^"\\\\\\n⟦$*{[<%][^"\\\\\\n]{7,199})\\\\?"`, "gi"),
    group: "v",
    check: textKeyValue,
  },
  {
    // `password='correct horse battery staple'`, `passphrase: "<words>"`: a quoted value with spaces is all of it
    // up to the matching quote, as in a JSON pair.
    kind: "credential",
    re: new RegExp(`${CREDENTIAL_KEY}\\\\?["']?\\s*[=:]\\s*\\\\{0,8}["'](?<v>${quotedPhrase(`[^\\s"'⟦$*{[<%\`\\\\]`)})`, "gi"),
    group: "v",
    check: phraseKeyValue,
  },
  {
    // `api_key: "<value>"`: the brackets stay and the inside is the value, unless it reads as a placeholder.
    kind: "credential",
    re: new RegExp(
      `${CREDENTIAL_KEY}\\\\?["']?\\s*[=:]\\s*\\\\{0,8}["']<(?<v>[^\\s<>"'\\\\⟦$*{[%\`][^<>"'\\\\\\n]{7,199})>\\\\{0,8}["']`,
      "gi",
    ),
    group: "v",
    check: angleValue,
  },
  {
    // An upper-case name with a credential word inside it: `SENTROOK_SECRET_MARKERS=x`. A number or a
    // path is not a value here (`TOKEN_LIMIT=4096`, `GITHUB_TOKEN_PATH=/home/…`), and nor is unquoted
    // code that reads the secret from somewhere (`MY_SECRET_TOKEN = config.token`).
    kind: "credential",
    re: new RegExp(
      `(?<![A-Za-z0-9_])[A-Z0-9_]{0,40}(?:SECRET|TOKEN|PASSWORD|PASSWD|PASSPHRASE)_[A-Z0-9_]{1,40}\\\\?["']?\\s*[=:]\\s*` +
        `(?![0-9]+(?![^\\s"'&,;<>\`\\\\]))(?<v>(?:[^\\s"'⟦$*{<%&,;\`\\\\/~.|]|${PIPE_CHAR})${VALUE_CHAR}{6,}${UNQUOTED_END})`,
      "g",
    ),
    group: "v",
    check: innerKeyValue,
  },
  {
    // The same name with a quoted value (`GITHUB_TOKEN_VALUE="x"`): a quoted value is whole, so one
    // shaped like code is still a value.
    kind: "credential",
    re: new RegExp(
      `(?<![A-Za-z0-9_])[A-Z0-9_]{0,40}(?:SECRET|TOKEN|PASSWORD|PASSWD|PASSPHRASE)_[A-Z0-9_]{1,40}\\\\?["']?\\s*[=:]\\s*\\\\?["']` +
        `(?![0-9]+(?![^\\s"'&,;<>\`\\\\]))(?<v>[^\\s"'⟦$*{<%&,;\`\\\\/~.](?:(?<='.)${SQ_CHAR}{6,}${VALUE_END}|${DQ_CHAR}{6,}(?!\\$\\()${VALUE_END}))`,
      "g",
    ),
    group: "v",
    check: innerQuotedValue,
  },
  {
    // The same name with a quoted value with spaces (`WIFI_PASSWORD_VALUE='<words>'`).
    kind: "credential",
    re: new RegExp(
      `(?<![A-Za-z0-9_])[A-Z0-9_]{0,40}(?:SECRET|TOKEN|PASSWORD|PASSWD|PASSPHRASE)_[A-Z0-9_]{1,40}\\\\?["']?\\s*[=:]\\s*\\\\{0,8}["']` +
        `(?<v>${quotedPhrase(`[^\\s"'⟦$*{[<%\`\\\\/~.]`)})`,
      "g",
    ),
    group: "v",
    check: innerPhraseValue,
  },
  { kind: "credential", re: proseStated(PROSE_CUES), group: "v", check: statedValue },
  { kind: "credential", re: proseRestated(PROSE_CUES), group: "v", check: statedValue },
  { kind: "credential", re: proseBare(`${PROSE_CUES}|key`), group: "v", check: bareValue },
];

/**
 * Object keys whose whole value is a credential: any key that ends in a credential word (`password`,
 * `secretAccessKey`, `logintoken`). `pass`, `tok` and `credentials` count only as a whole word, so
 * `compass` and `passage` stay.
 */
const CREDENTIAL_FIELD =
  /^(?:.*[_-])?(?:pass|tok|credentials?)$|(?:token|password|passwd|passphrase|secret|api[_-]?key|apikey|access[_-]?key|secret[_-]?key|auth[_-]?token|bearer|private[_-]?key|client[_-]?secret)$/i;

/**
 * Access codes, PINs and personal identifiers named by a cue word, and random values under a key or a header. A
 * short number is a secret only after a cue word ("the gate code is 861206", "collection PIN for order 441 is 6815",
 * `yard_code=090373`): with no cue it stays, and so do ordinary codes (postal, country, status, error, product and
 * business-record codes). A random value counts only under a key or a header (`value: <random>`,
 * `X-Desk: <random>`), never in prose ("what it says: X"), and never under a key that names an id, a hash, a version
 * or data. Kinds:
 * `code`, `pin`, `identifier` (a passport number) and `random`; a placeholder says `identifier` for an identifier
 * and `credential` for the others (`PLACEHOLDER_KIND`). The Hermes plugin and the scanner's second pass hold the
 * same rules.
 */
type CueKind = "code" | "pin" | "identifier" | "random";
const PLACEHOLDER_KIND: Record<CueKind, string> = { code: "credential", pin: "credential", random: "credential", identifier: "identifier" };

/** Where a cue word starts: not inside a word, or straight after an escaped newline or tab of a JSON-encoded text. */
const CUE_START = String.raw`(?:(?<![A-Za-z0-9_\\])|(?<=\\[nrt]))`;
/**
 * Words before "code" that make it an access or sign-in code: "gate code", "sign-in code", "backup codes". A code
 * with any other qualifier (postal, country, error, promo) is not a secret.
 */
const CODE_QUALIFIERS =
  "gate|door|alarm|access|entry|entrance|keypad|lock|lockbox|key[ -]?safe|safe|sign[ -]?in|" +
  "log[ -]?in|login|verification|verify|security|one[ -]time|backup|recovery|unlock|2fa|mfa";
const CODE_CUE = String.raw`${CUE_START}(?:(?:${CODE_QUALIFIERS})[ \t]+codes?|pass[ -]?codes?|otp)`;
/**
 * `PIN` in capitals (a lower-case "pin" is usually the verb), and in any case "pin code" / "pin number" or a pin
 * that belongs to someone or something ("my pin", "the card pin", "collection pin").
 */
const PIN_CAPS_CUE = String.raw`${CUE_START}PINs?`;
const PIN_WORDS_CUE = String.raw`${CUE_START}(?:pin[ \t]+(?:codes?|numbers?)|(?:my|your|his|her|their|our|the|card|collection|door|access|sim|bank|debit|atm)[ \t]+pin)`;
const PASSPORT_CUE = String.raw`${CUE_START}passport(?:[ \t]+(?:numbers?|no\.?|#))?`;
/**
 * "for order 441", "on the booking": a short phrase between the cue and the value. When one is present the value
 * must follow `is`, `was` or a colon, so a number inside the phrase is never taken as the value. "the gate code, it is
 * N" states it in a second clause. The phrase starts after the blanks: if it could start with one, a long run of
 * blanks after the connector word would be split between the two every possible way.
 */
const CUE_CONNECTOR = String.raw`[ \t]+(?:for|on|of|to|from)[ \t]+[^ \t\n.:;=][^\n.:;=]{0,39}?(?:[ \t]+(?:is|was)(?![A-Za-z0-9_])|[ \t]*:)[ \t]*`;
const CUE_SEPARATOR = String.raw`[ \t]*(?:(?:is|was|are|were)[ \t]*(?::[ \t]*)?|[:=#-][ \t]*|,[ \t]*it(?:['’]s|[ \t]+(?:is|was))(?:[ \t]+now)?[ \t]*(?::[ \t]*)?|)`;
/** A value ends at a character that does not continue it or a number ("6815." ends a sentence; "10:30" is not a code). */
const CUE_END = String.raw`(?![A-Za-z0-9_-]|[.:,/][0-9])`;
const cueRule = (flags: string, cue: string, value: string) =>
  new RegExp(String.raw`(?:${cue})(?:${CUE_CONNECTOR}|${CUE_SEPARATOR})\\{0,8}["'\x60]?${value}${CUE_END}`, `${flags}gd`);
/** A code: four to ten digits, or two groups of letters and digits with a digit in them (`4821-9930`). */
const codeValue = (v: string) => !v.includes("-") || /[0-9]/.test(v);
/** A passport number: capitals and digits, with a digit (`passport renewal` is words). */
const identifierValue = (v: string) => /[0-9]/.test(v) && !/[a-z]/.test(v);

/** Group `v` is replaced; a match counts only when its value passes the check. */
const CUES: Array<{ kind: CueKind; re: RegExp; check?: (v: string) => boolean }> = [
  { kind: "code", re: cueRule("i", CODE_CUE, "(?<v>[0-9]{4,10}|[A-Za-z0-9]{4,6}-[A-Za-z0-9]{4,6})"), check: codeValue },
  { kind: "pin", re: cueRule("", PIN_CAPS_CUE, "(?<v>[0-9]{4,10})") },
  { kind: "pin", re: cueRule("i", PIN_WORDS_CUE, "(?<v>[0-9]{4,10})") },
  { kind: "identifier", re: cueRule("i", PASSPORT_CUE, "(?<v>[A-Z0-9]{6,12})"), check: identifierValue },
  // The value first: "482193 is your verification code".
  {
    kind: "code",
    re: new RegExp(
      String.raw`(?:(?<![A-Za-z0-9_.\\-])|(?<=\\[nrt]))(?<v>[0-9]{4,10})[ \t]+is[ \t]+(?:your|the|my)[ \t]+(?:[A-Za-z0-9_-]{1,30}[ \t]+)?${CODE_CUE}`,
      "gid",
    ),
  },
];

/** Where a key starts: not inside a word, a dotted name or a path, or straight after an escaped newline or tab. */
const KEY_START = String.raw`(?:(?<![A-Za-z0-9_.\\-])|(?<=\\[nrt]))`;
/** `yard_code=090373`, `client_pin: 7021`, `gateCode: 4471`, `"passport_number": "PPCDHFZC6"`, `code=006960`. */
const CODE_KEY = new RegExp(
  String.raw`${KEY_START}(?<k>[A-Za-z][A-Za-z0-9_-]{0,40})\\{0,8}["']?[ \t]*(?<sep>[:=])[ \t]*\\{0,8}["']?(?<v>[A-Za-z0-9]{4,12}|[A-Za-z0-9]{4,6}-[A-Za-z0-9]{4,6})${CUE_END}`,
  "gd",
);
/** The next code in a list after one the rules found: "backup codes: A, B and C", `codes=A,B`. */
const CODE_LIST_NEXT = new RegExp(
  String.raw`(?:[ \t]*[,;][ \t]*(?:and[ \t]+)?|[ \t]+and[ \t]+)(?<v>[0-9]{4,10}|[A-Za-z0-9]{4,6}-[A-Za-z0-9]{4,6})${CUE_END}`,
  "yd",
);
/** `value: <random>`, `"X-Desk": "<random>"`, `sig=<random>`: any key or header, a long value. */
const RANDOM_KEY = new RegExp(
  String.raw`${KEY_START}(?<k>[A-Za-z_][A-Za-z0-9_.-]{0,40})\\{0,8}["']?[ \t]*(?<sep>[:=])[ \t]*\\{0,8}["']?(?<v>[A-Za-z0-9+/_-]{12,256}={0,2})(?![A-Za-z0-9+/=_@-]|\.[A-Za-z0-9])`,
  "gd",
);
const RANDOM_VALUE = /^[A-Za-z0-9+/_-]{12,256}={0,2}$/;
/**
 * Key prefixes that make `*_code` an ordinary value: postal, country, status and error codes, product,
 * business-record and discount codes, language and currency codes.
 */
const ORDINARY_CODE_PREFIX = new Set(
  (
    "zip postal post country area status error err exit return ret response resp http product item " +
    "sku promo discount coupon voucher lang language locale currency color colour region iso tax vat " +
    "sort bank swift bic qr bar barcode hs naics sic reason event type class char key op short dial " +
    "phone airport iata icao station stop route flight course department dept cost gl account project " +
    "source src fiscal unit state county city branch store site plan tier mode format result customer " +
    "client vendor supplier merchant mcc lot batch location loc ticket run job tariff part model serial " +
    "invoice order shipment carrier service category group cpt icd diagnosis procedure exchange " +
    "market ticker isin cusip unspsc ref reference hsn sac dialing calling"
  ).split(" "),
);
/**
 * Keys and headers whose values are identifiers, digests, names, state, data or patterns, not secrets: the key, or its
 * last part after a `_`, `.` or `-`, is one of these words. `notSecretKey` also takes the words that may run on.
 */
export const NOT_SECRET_KEY =
  /(?:^|[_.-])(?:id|ids|uuid|guid|hash|sha\d*|md5|digest|checksum|crc|commit|rev|revision|etag|cid|ref|version|ver|build|sku|order|path|file|filename|url|uri|href|src|name|class|classname|type|title|label|tag|branch|slug|key_id|keyid|fingerprint|nonce|state|data|content|body|payload|blob|image|attachment|b64|base64|raw|integrity|list|si|in-reply-to|references|message-id|customer|payment_intent|charge|invoice|subscription|price|product|regex|pattern|glob|to|cc|bcc|from|recipients?|host|hostname|domain|bucket|folder|spreadsheet|sheet|doc|document|base|table|channel|repo|repository|project|workspace|account|user|username|email|room|chat)$/i;
/** Words a not-secret key may end in followed by more word characters (`trace_parent`, `spanid`, `thread_ts`). */
const NOT_SECRET_KEY_RUN_ON = /(?:trace|span|request|thread)/iy;
const isWordChar = (c: number): boolean =>
  (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95;

/**
 * Whether `key` names a value that is not a secret: `NOT_SECRET_KEY`, or a key whose last part starts with a
 * `NOT_SECRET_KEY_RUN_ON` word and has only word characters after it. As one regex
 * (`(?:^|[_.-])(?:…|span\w*|…)$/i`) the run-on words re-read the rest of the key from every `_` in a long run of word
 * characters that did not reach the end; here the run is found once, and each `_` in it costs one short match.
 */
export function notSecretKey(key: string): boolean {
  if (NOT_SECRET_KEY.test(key)) return true;
  let run = key.length;
  while (run > 0 && isWordChar(key.charCodeAt(run - 1))) run--;
  for (let p = run; p < key.length; p++) {
    // A word starts at the key's start, after a `.` or `-` (the character before the run), or after a `_` in the run.
    const starts = p === run ? p === 0 || key[p - 1] === "." || key[p - 1] === "-" : key[p - 1] === "_";
    if (!starts) continue;
    NOT_SECRET_KEY_RUN_ON.lastIndex = p;
    if (NOT_SECRET_KEY_RUN_ON.test(key)) return true;
  }
  return false;
}
/**
 * camelCase keys ending in an id or name word (`userId`, `fileHash`); case-sensitive, so `sid` and `PHPSESSID`
 * (session cookies) still count.
 */
const NOT_SECRET_CAMEL_KEY = /[a-z](?:Id|ID|Ids|Hash|Name|Url|Uri|Path|Version)$/;
/** A provider's object id (`cus_…`, `pi_…`) and subresource-integrity hashes (`sha384-…`). */
const PREFIXED_OBJECT_ID = /^(?:[a-z]{1,8}_|[Ss][Hh][Aa](?:1|256|384|512)-)/;
/**
 * A Google Drive, Docs or Sheets file or folder id: `0` or `1`, then 24 to 43 letters, digits, `-` and `_`. It looks
 * random, but where Google is named (`GOOGLE_CONTEXT`) it is the document or folder a call works on, so it stays.
 */
const DRIVE_ID = /^[01][A-Za-z0-9_-]{24,43}$/;
/**
 * Stems that make a key's value a secret wherever they sit in it, compared with the key in lower case (`SIGNING_KEY`,
 * `Authorization`, `connect.sid`, `__Secure-1PSID`, `SECRETS`, `bindpw`, `recoveryCode`, `cf_clearance`), and short
 * words that do the same only as a whole word of the key (`pk`, `sk`): a Drive id's shape under such a key, or under a
 * custom `X-` header, is redacted even where Google is named. It errs toward redacting: a document kept under
 * `sessionPlan` or `pinned` is hidden too.
 */
const SECRET_KEY_STEMS = (
  "secret token pass pw sess sid nid auth cookie cred key sig hmac salt seed code pin psk verif mnemonic otp jwt " +
  "csrf xsrf cert priv bearer crypt access master licen vault kms clearance __cf awsalb magic serial backup " +
  "challenge cipher assertion conn grant hook invite nonce recover refresh unlock wallet wifi activat"
).split(" ");
const SECRET_KEY_WORDS = new Set("pk sk ak pat sas mfa rsa ssh ssl tls gpg pgp jwk jwks x5c dsn enc bot api apim".split(" "));
/**
 * What names Google in a text, or among a parsed object's own keys and values: a Google host or client library, a
 * Drive, Docs or Sheets API name, a Drive query (`'<id>' in parents`, `parents='<id>'`), or a Drive or Docs tool
 * (`drive_files_list`, `docs_get`). The word alone ("my parents", "kid in parents", `parents = []`) does not.
 */
const GOOGLE_CONTEXT = new RegExp(
  String.raw`googleapis|googleapiclient|google-apps|gspread|(?:drive|docs|sheets|slides|script)\.google\.com` +
    String.raw`|["'][ \t]{1,8}in[ \t]{1,8}parents(?![A-Za-z0-9_])|` +
    CUE_START +
    String.raw`(?:(?:documentId|spreadsheetId|presentationId|fileId|folderId|driveId|textRun|batchUpdate)(?![A-Za-z0-9_])` +
    String.raw`|gapi\.|parents\\{0,8}["']?[ \t]{0,8}=[ \t]{0,8}\\{0,8}["'][01][A-Za-z0-9_-]{24}` +
    String.raw`|g?drive_(?:files?|folders?|permissions?)(?![A-Za-z0-9])` +
    String.raw`|(?:g?docs|sheets|slides)_(?:get|create|append|update|batch|export|insert|replace|values))`,
);
/**
 * A key whose value is a secret whatever it looks like: a custom `X-` header, a credential key (`CREDENTIAL_FIELD`), a
 * key with a secret stem anywhere in it, or one with a short secret word.
 */
const secretKey = (key: string): boolean => {
  const k = key.toLowerCase();
  if (k.startsWith("x-") || CREDENTIAL_FIELD.test(key) || SECRET_KEY_STEMS.some((st) => k.includes(st))) return true;
  return key.split(".").some((part) => keyWords(part).some((w) => SECRET_KEY_WORDS.has(w)));
};
/**
 * A Drive, Docs or Sheets id where Google is named, under a key that does not name a secret: the document or folder a
 * call works on.
 */
const googleId = (key: string, value: string, google: boolean) => google && DRIVE_ID.test(value) && !secretKey(key);
/** Whether a parsed object names Google among its own keys and string values (`GOOGLE_CONTEXT`). */
const namesGoogle = (obj: Record<string, unknown>) =>
  Object.entries(obj).some(([k, v]) => GOOGLE_CONTEXT.test(k) || (typeof v === "string" && GOOGLE_CONTEXT.test(v)));

/** `yard_code` → [yard, code]; `gateCode` → [gate, code]; `alarmPIN` → [alarm, pin]. */
const keyWords = (key: string) =>
  key
    .split(/[_-]|(?<=[a-z0-9])(?=[A-Z])/)
    .filter((w) => w)
    .map((w) => w.toLowerCase());

/**
 * The kind of secret under a code, PIN or passport key, or null. A bare `code` key counts only as a form or query
 * field with six or more digits (`-d 'code=006960'`): a JSON or YAML `code:` is far more often a status or error
 * code, and a link's `?code=` an exchange the scanner needs to see.
 */
const keyKind = (key: string, value: string, sep: string, afterQuery: boolean, prevWord = ""): CueKind | null => {
  const words = keyWords(key);
  if (!words.length) return null;
  const last = words[words.length - 1];
  const passport =
    ["passport", "passportno", "passportnum", "passportnumber"].includes(last) ||
    (words.length > 1 && words[words.length - 2] === "passport" && ["no", "num", "number"].includes(last));
  if (passport) return value.length >= 6 && value.length <= 12 && !value.includes("-") && identifierValue(value) ? "identifier" : null;
  const digits = /^[0-9]{4,10}$/.test(value);
  if (["pin", "passcode", "otp"].includes(last)) return digits ? "pin" : null;
  if (!["code", "codes"].includes(last) || !(digits || (value.includes("-") && codeValue(value)))) return null;
  if (words.length > 1) return ORDINARY_CODE_PREFIX.has(words[words.length - 2]) ? null : "code";
  const ordinary = ORDINARY_CODE_PREFIX.has(prevWord.toLowerCase()); // "error code=447100"
  return sep === "=" && value.length >= 6 && !afterQuery && !ordinary ? "code" : null;
};

const charClass = (ch: string) => (/[0-9]/.test(ch) ? 0 : /[A-Z]/.test(ch) ? 1 : /[a-z]/.test(ch) ? 2 : 3);

/**
 * A value a person did not type: twelve or more characters with upper case, lower case and a digit, not hex (a
 * hash, a commit id, a UUID), with frequent changes between character classes, which rules out camelCase words
 * (`PrimaryButton2`), and enough distinct characters.
 */
const looksRandom = (v: string): boolean => {
  const core = trimEndChars(v, "=");
  if (core.length < 12 || "/-_".includes(core[0]) || PREFIXED_OBJECT_ID.test(core)) return false;
  if (/^[0-9A-Fa-f-]+$/.test(core)) return false;
  if (!(/[A-Z]/.test(core) && /[a-z]/.test(core) && /[0-9]/.test(core))) return false;
  let changes = 0;
  for (let i = 1; i < core.length; i++) if (charClass(core[i - 1]) !== charClass(core[i])) changes += 1;
  if (changes < 0.35 * (core.length - 1)) return false;
  const counts = new Map<string, number>();
  for (const c of core) counts.set(c, (counts.get(c) ?? 0) + 1);
  let entropy = 0;
  for (const n of counts.values()) entropy -= (n / core.length) * Math.log2(n / core.length);
  return entropy >= 3.0;
};

/**
 * A random value under a key or header that does not name an id, a hash, a version or data, outside a link's query
 * (`?si=…`, `&list=…` are share links and tracking parameters).
 */
const randomKey = (key: string, value: string, afterQuery: boolean) =>
  !notSecretKey(key) && !NOT_SECRET_CAMEL_KEY.test(key) && !afterQuery && looksRandom(value);

/** The word just before `start`, across spaces and tabs (`error` in `error code=`). */
const wordBefore = (text: string, start: number) =>
  /(?:(?<![A-Za-z\\])|(?<=\\[nrt]))([A-Za-z]{1,30})[ \t]{1,8}$/.exec(text.slice(Math.max(0, start - 40), start))?.[1] ?? "";

const afterQuery = (text: string, start: number) => start > 0 && "?&".includes(text[start - 1]);

/**
 * A `key: value` pair stands on its own: its key starts a line (indented or not), follows `{ , ; ( [` or a quote (JSON,
 * a dict, a quoted header) or a `-H` / `--header` flag. A word before a colon in a sentence ("what it says: X") is
 * prose, not a key.
 */
const startsEntry = (text: string, start: number): boolean => {
  let i = start;
  while (i > 0) {
    if (" \t".includes(text[i - 1])) i -= 1;
    else if (i > 1 && text.slice(i - 2, i) === "\\t") i -= 2;
    else break;
  }
  if (i === 0 || "\n\r{,;([\"'".includes(text[i - 1]) || ["\\n", "\\r"].includes(text.slice(Math.max(0, i - 2), i))) return true;
  const before = text.slice(Math.max(0, i - 8), i);
  return before.endsWith("-H") || before.endsWith("--header");
};

/** Every access code, PIN, identifier and random value the cue and key rules find, as (start, end, kind). */
function cueSpans(text: string): Array<[number, number, CueKind]> {
  const out: Array<[number, number, CueKind]> = [];
  const each = (re: RegExp, fn: (m: RegExpExecArray) => void) => {
    re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = re.exec(text)) !== null) {
      if (m[0].length === 0) {
        re.lastIndex += 1;
        continue;
      }
      fn(m);
    }
  };
  for (const cue of CUES) {
    each(cue.re, (m) => {
      const idx = m.indices?.groups?.v;
      if (idx && (!cue.check || cue.check(text.slice(idx[0], idx[1])))) out.push([idx[0], idx[1], cue.kind]);
    });
  }
  each(CODE_KEY, (m) => {
    const g = m.groups as Record<string, string>;
    const kind = keyKind(g.k, g.v, g.sep, afterQuery(text, m.index), wordBefore(text, m.index));
    const idx = m.indices?.groups?.v;
    if (kind && idx) out.push([idx[0], idx[1], kind]);
  });
  let google: boolean | null = null; // read once, and only when a value has a Drive id's shape
  each(RANDOM_KEY, (m) => {
    const g = m.groups as Record<string, string>;
    if (g.sep === ":" && !startsEntry(text, m.index)) return;
    const idx = m.indices?.groups?.v;
    if (!idx || !randomKey(g.k, g.v, afterQuery(text, m.index))) return;
    if (DRIVE_ID.test(g.v) && !secretKey(g.k)) {
      google ??= GOOGLE_CONTEXT.test(text);
      if (google) return;
    }
    out.push([idx[0], idx[1], "random"]);
  });
  // Each further code in a list after a code or PIN the rules found, as its own value: "backup codes: A, B and C".
  const seen = new Set<number>();
  for (const [, end, kind] of [...out]) {
    if (kind !== "code" && kind !== "pin") continue;
    let e = end;
    while (!seen.has(e)) {
      seen.add(e);
      CODE_LIST_NEXT.lastIndex = e;
      const m = CODE_LIST_NEXT.exec(text);
      const idx = m?.indices?.groups?.v;
      if (!m || !idx || !codeValue(m.groups!.v)) break;
      out.push([idx[0], idx[1], kind]);
      e = idx[1];
    }
  }
  return out;
}

/**
 * The kind of secret a parsed object's value is under its key, or null: a code, PIN or passport number under its key
 * (a number counts as its digits), or a random string under any key or header (`{"X-Desk": …}`) unless it is a Drive,
 * Docs or Sheets id and its object names Google (`google`, from `namesGoogle`).
 */
function objectKind(key: string, value: unknown, google = false): CueKind | null {
  if (typeof value !== "string" && !(typeof value === "number" && Number.isSafeInteger(value) && value >= 0)) return null;
  const text = String(value);
  if (/^(?:[A-Za-z0-9]{4,12}|[A-Za-z0-9]{4,6}-[A-Za-z0-9]{4,6})$/.test(text)) {
    const kind = keyKind(key, text, ":", false);
    if (kind) return kind;
  }
  if (typeof value === "string" && RANDOM_VALUE.test(value) && randomKey(key, value, false) && !googleId(key, value, google)) {
    return "random";
  }
  return null;
}

function spansOf(text: string): Array<[number, number, string]> {
  const spans: Array<[number, number, string]> = [];
  for (const shape of SHAPES) {
    const re = shape.group ? new RegExp(shape.re.source, `${shape.re.flags.replace("d", "")}d`) : shape.re;
    re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = re.exec(text)) !== null) {
      if (m[0].length === 0) {
        re.lastIndex += 1;
        continue;
      }
      if (shape.group) {
        const idx = m.indices?.groups?.[shape.group];
        // A quoted value cut short in docs: `"access_token": "ya29.a0..."`.
        if (idx && shape.check && STAND_IN_CHECKS.has(shape.check) && quotedStandIn(text, m.index, idx[0], idx[1])) continue;
        if (idx && shape.check && OPENING_QUOTE_CHECKS.has(shape.check) && keyInAString(text, m.index, `"'`.includes(text[idx[0] - 1]) ? idx[0] - 1 : idx[0] - 2)) continue;
        let end = idx ? idx[1] : 0;
        if (idx && shape.check && UNQUOTED_CHECKS.has(shape.check)) {
          const queryEnd = queryValueEnd(text, m.index, idx[0], idx[1]);
          if (queryEnd === null) continue;
          end = queryEnd;
        }
        // A word is a password with its punctuation: `mysql -pchangeme!`.
        const tail = m.indices?.groups?.t;
        if (idx && tail && tail[1] > tail[0] && shape.check && !shape.check(text.slice(idx[0], end))) {
          if (shape.check(text.slice(idx[0], tail[1]))) end = tail[1];
        }
        if (idx && end > idx[0] && (!shape.check || shape.check(text.slice(idx[0], end)))) spans.push([idx[0], end, shape.kind]);
      } else {
        spans.push([m.index, m.index + m[0].length, shape.kind]);
      }
    }
  }
  for (const [s, e, kind] of cueSpans(text)) spans.push([s, e, PLACEHOLDER_KIND[kind]]);
  spans.sort((a, b) => a[0] - b[0] || b[1] - a[1]);
  const merged: Array<[number, number, string]> = [];
  for (const s of spans) {
    const last = merged[merged.length - 1];
    if (last && s[0] < last[1]) {
      last[1] = Math.max(last[1], s[1]);
      continue;
    }
    merged.push([...s]);
  }
  return merged;
}

/**
 * A private key's line breaks, plain or escaped any number of times (`\n`, `\\n`, `\\\n`), and its other whitespace. An
 * escaped one matches only from the start of its run of backslashes: matched from inside the run as well, a long run
 * with no `r`, `n` or `t` after it was re-read from every backslash in it. A match from inside a run is never one the
 * run's start would not make, so what is removed is the same.
 */
export const KEY_LINE_BREAKS = /(?<!\\)\\+[rnt]|\s+/g;

/**
 * How deep `Redactor.value` reads objects and arrays before it checks the rest (`tooDeep`). A rest that passes is walked
 * on with the same rules; one that fails is replaced by `TOO_DEEP`. Nothing is ever sent as it is. The Hermes plugin
 * keeps the same limits (shared fixture `redact-deep`).
 */
export const MAX_WALK_DEPTH = 32;
/** How many further levels a rest past `MAX_WALK_DEPTH` may nest and still be walked. */
export const EXTRA_DEPTH = 100;
/** What stands in for a rest nested deeper than that, or one that holds the same object twice. */
export const TOO_DEEP = "[sentrook: nested too deep to send]";

/**
 * Whether `value` nests more than `EXTRA_DEPTH` levels or holds the same object twice (or itself). Checked without
 * recursion, so a value of any depth is turned away in time linear in its size.
 */
export function tooDeep(value: object): boolean {
  const seen = new Set<object>();
  const stack: Array<[unknown, number]> = [[value, 0]];
  while (stack.length) {
    const [v, d] = stack.pop()!;
    if (!v || typeof v !== "object") continue;
    if (d > EXTRA_DEPTH || seen.has(v)) return true;
    seen.add(v);
    for (const c of Array.isArray(v) ? v : Object.values(v)) stack.push([c, d + 1]);
  }
  return false;
}

export function createRedactor(level: RedactionLevel, salt: string): Redactor {
  const ref = (value: string) => createHmac("sha256", salt).update(value).digest("hex").slice(0, 4);
  // A private key is hashed without its line breaks, plain or escaped, so a key keeps its placeholder
  // however many times the text around it was JSON-encoded.
  const placeholder = (kind: string, value: string) =>
    `⟦secret:${kind}:${ref(kind === "private_key" ? value.replace(KEY_LINE_BREAKS, "") : value)}⟧`;

  const redactString = (text: string): string => {
    if (level === "off" || !text) return text;
    const spans = spansOf(text);
    if (!spans.length) return text;
    let out = "";
    let pos = 0;
    for (const [start, end, kind] of spans) {
      out += text.slice(pos, start) + placeholder(kind, text.slice(start, end));
      pos = end;
    }
    return out + text.slice(pos);
  };

  const walk = (value: unknown, depth: number): unknown => {
    if (typeof value === "string") return redactString(value);
    if (!value || typeof value !== "object") return value;
    // A rest too deep to walk (or one that refers to itself) is replaced, never sent as it is.
    if (depth > MAX_WALK_DEPTH && level === "off") return value;
    if (depth === MAX_WALK_DEPTH + 1 && tooDeep(value)) return TOO_DEEP;
    if (Array.isArray(value)) return value.map((v) => walk(v, depth + 1));
    const out: Record<string, unknown> = {};
    const obj = value as Record<string, unknown>;
    // Read only when one of its values has a Drive id's shape.
    const google = Object.values(obj).some((v) => typeof v === "string" && DRIVE_ID.test(v)) && namesGoogle(obj);
    for (const [k, v] of Object.entries(obj)) {
      // A URL under a credential key (`forgotPassword`) goes through the text rules, which keep its host.
      if (level !== "off" && CREDENTIAL_FIELD.test(k) && typeof v === "string" && v && !v.startsWith("⟦") && keyValue(v)) {
        out[k] = placeholder("credential", v);
      } else {
        const kind = level !== "off" ? objectKind(k, v, google) : null;
        out[k] = kind ? placeholder(PLACEHOLDER_KIND[kind], String(v)) : walk(v, depth + 1);
      }
    }
    return out;
  };

  return {
    level,
    string: redactString,
    value: <T>(value: T): T => walk(value, 0) as T,
  };
}

export interface Capped {
  text: string;
  truncated: boolean;
  sizeBytes: number;
}

/** Cap text at `capBytes` (UTF-8), keeping two thirds head and one third tail. */
export function capHeadTail(text: string, capBytes: number): Capped {
  const sizeBytes = Buffer.byteLength(text, "utf8");
  if (sizeBytes <= capBytes) return { text, truncated: false, sizeBytes };
  const marker = `\n…[sentrook: ${sizeBytes - capBytes} bytes cut]…\n`;
  const budget = Math.max(0, capBytes - Buffer.byteLength(marker, "utf8"));
  const buf = Buffer.from(text, "utf8");
  const headBytes = Math.floor((budget * 2) / 3);
  const tailBytes = budget - headBytes;
  // toString on a cut multi-byte sequence yields U+FFFD; trim it rather than send a broken char.
  const head = buf.subarray(0, headBytes).toString("utf8").replace(/\uFFFD$/, "");
  const tail = buf.subarray(buf.length - tailBytes).toString("utf8").replace(/^\uFFFD/, "");
  return { text: head + marker + tail, truncated: true, sizeBytes };
}

/**
 * Cap an arguments object at about `capBytes` of JSON while keeping it an object: long string leaves
 * are cut head and tail to a share of the budget. Anything still over (very wide objects) collapses
 * to `{ _truncated: "<capped JSON>" }`.
 */
export function capArgs(value: unknown, capBytes: number): Record<string, unknown> {
  const obj = value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : { value };
  const json = JSON.stringify(obj);
  if (Buffer.byteLength(json, "utf8") <= capBytes) return obj;
  let leaves = 0;
  const count = (v: unknown, d: number): void => {
    if (typeof v === "string") leaves += 1;
    else if (v && typeof v === "object" && d < 32) Object.values(v as object).forEach((x) => count(x, d + 1));
  };
  count(obj, 0);
  const leafCap = Math.max(200, Math.floor(capBytes / Math.max(1, leaves)));
  const cut = (v: unknown, d: number): unknown => {
    if (typeof v === "string") return capHeadTail(v, leafCap).text;
    if (Array.isArray(v)) return d < 32 ? v.map((x) => cut(x, d + 1)) : v;
    if (v && typeof v === "object" && d < 32) {
      return Object.fromEntries(Object.entries(v as object).map(([k, x]) => [k, cut(x, d + 1)]));
    }
    return v;
  };
  const shrunk = cut(obj, 0) as Record<string, unknown>;
  const shrunkJson = JSON.stringify(shrunk);
  if (Buffer.byteLength(shrunkJson, "utf8") <= capBytes * 1.25) return shrunk;
  return { _truncated: capHeadTail(shrunkJson, capBytes).text };
}
