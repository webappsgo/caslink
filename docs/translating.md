# Translating Caslink

`src/common/i18n/locales/en.json` is the source for user-facing translation
keys. Translators never edit it; they translate its values. The server, CLI, and
agent embed the same locale files, with no external locale files at runtime.

## Supported languages

Caslink currently ships eight locale files. This count must match the locale
registry and the language list in the README.

| Code | Language | Native name | Direction | CLDR plural categories |
|------|----------|-------------|-----------|-------------------------|
| `ar` | Arabic | العربية | RTL | zero, one, two, few, many, other |
| `de` | German | Deutsch | LTR | one, other |
| `en` | English | English | LTR | one, other |
| `es` | Spanish | Español | LTR | one, other |
| `fr` | French | Français | LTR | one, other (0 is one) |
| `it` | Italian | Italiano | LTR | one, many, other (`many` for round multiples of 1,000,000) |
| `ja` | Japanese | 日本語 | LTR | other |
| `zh` | Chinese | 中文 | LTR | other |

Every locale is complete across the server, CLI, and agent. Adding a language
requires a complete embedded locale file, a registry entry with direction and
plural categories, and an updated supported-language table in the project
documentation in the same change. Runtime defaults include every embedded
locale; operators may narrow the enabled set, but not below the six languages
required by the specification.

## Contribute a translation

AI-assisted translation is expected when the author can produce reliable,
fluent wording. Human translators can refine it at any time, and their
corrections take precedence in later updates. If a language is outside the
author's fluency, leave it for a human translator instead of shipping a guess.

Open a pull request (or send the maintainer a file) containing one locale file,
`{lang}.json`. For a new language, include its registry and configuration
entries as well. To update an existing language, edit only that language's
locale file. Translators may add their name or handle to that file's
`meta.translators`; maintainers update this page and the README credits when
merging.

## Translation rules

- Use UTF-8 JSON with the same structure, key order, and message keys as
  `en.json`, two-space indentation, no trailing commas, and no comments. Never
  translate or rename keys; translate values only.
- Preserve every named placeholder exactly, including braces, such as
  `{count}`, `{total}`, and `{datetime}`. Its position may change to fit the
  language. A missing or renamed placeholder fails validation.
- Provide every CLDR plural category required by the language. All plural
  messages require `other`; `zero` may also be supplied as an explicit
  zero-count message. `{count}` may be omitted in any category, but every
  other placeholder must appear unchanged in each category.
- Write each value as a complete phrase. Do not build sentences by joining
  fragments. Report unclear or fragmentary English source text so it can be
  corrected in the source locale.
- Keep one consistent register in each language (formal address where
  applicable). Use short, neutral wording without slang, humor, or idioms that
  do not travel.
- Keep product and brand names, protocol and technology names (API, Tor,
  `.onion`, I2P, JSON, token), code, filenames, configuration keys, URLs, and
  literal values users type (such as `dark` and `auto`) unchanged.
- Keep `llms.txt` headings, instructions, and route-registry summaries in
  English. Resolved branding strings in that document follow the request
  language. The license-mandated DB-IP attribution text also stays unchanged.
- Keep the last-resort PART 16 error page in English without translation
  lookup. The service worker's first-use offline fallback is also English and
  uses `lang="en"`; the first page load replaces it with translated offline
  strings.
- Follow the language's typography rules, including punctuation spacing and
  quotation marks. Number and date formatting comes from the locale-aware
  implementation, not translated strings.
- Layouts may grow by about 40% in translation. Review at 320, 768, and 1280
  pixels and confirm that text is not clipped or overflowing. Check RTL
  languages mirrored. For scripts the system font stack may not cover, add a
  font-stack entry and verify long unspaced text wraps with
  `overflow-wrap: anywhere`.

## Glossary

Use the same term consistently throughout each locale. Keep technical product
names and protocol terms unchanged as described above.

| English term | Translation guidance |
|--------------|---------------------|
| account | The person's Caslink account; distinguish it from an organization account. |
| administrator / Server Admin | An application administrator, not an operating-system user. |
| API token | A bearer credential; never translate the literal `token` in code or protocol names. |
| link | A shortened URL managed by Caslink; use the locale's established web-link term. |
| organization | A Caslink organization with members and roles. |
| passkey | Keep the WebAuthn credential term recognizable; do not translate protocol identifiers. |
| recovery key | A one-time account recovery credential. |
| revoke | Permanently invalidate a token, session, or credential. |
| rotate | Replace a credential with a new value and invalidate the old value. |
| session | An authenticated browser or API session; distinguish it from a login attempt. |
| user | An end-user account; distinguish it from a Server Admin. |

## Review and credits

Maintainers check tests, placeholders, plural categories, terminology, and the
layout review above. Native-speaker review is welcome but is not a merge gate.
AI assistants keep every locale synchronized with English key additions,
changes, and removals in the same change, using best-effort translations when
fluent. No marker is needed. A locale is retired only when its maintainer asks.

The README language count and this credit table must each match the number of
locale files. Contributors may opt into credit by adding their name or handle
to the locale's `meta.translators` field; no translator names are currently
recorded.

| Locale | Translator credit |
|--------|-------------------|
| Arabic (`ar`) | No name supplied |
| German (`de`) | No name supplied |
| English (`en`) | No name supplied |
| Spanish (`es`) | No name supplied |
| French (`fr`) | No name supplied |
| Italian (`it`) | No name supplied |
| Japanese (`ja`) | No name supplied |
| Chinese (`zh`) | No name supplied |
