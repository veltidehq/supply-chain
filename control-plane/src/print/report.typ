// The shared look of printed reports (DESIGN.md "Printed report"): the print palette, the page with its footer,
// the severity marker and the blocks. What it shows is data from JSON, never markup.

#let ink = rgb("#1A1A1A")
#let quiet-ink = rgb("#555555")
#let hairline = 0.5pt + rgb("#D0D0D0")
#let severities = (
  critical: (steps: 4, ink: rgb("#9A4A2E")),
  high: (steps: 3, ink: rgb("#855A14")),
  medium: (steps: 2, ink: rgb("#4A5E6B")),
  low: (steps: 1, ink: rgb("#1F3B33")),
)

#let quiet(body) = text(fill: quiet-ink, body)
// NOTE: the static SemiBold file has a family name of its own.
#let bold(body) = text(font: "IBM Plex Sans SmBld", weight: 600, body)
#let mono(value) = text(font: "IBM Plex Mono", size: 0.92em, value)

// A name or an ID without spaces can be longer than its cell: its line can end at each empty box, which adds no
// character to copied text.
#let in-pieces(value) = value.matches(regex("[^/@:._-]{1,12}[/@:._-]*|[/@:._-]+")).map(piece => piece.text).join(box())

// Four bars and the word, so that a black-and-white print stays readable.
#let severity(level, word) = {
  let known = severities.at(level, default: (steps: 0, ink: quiet-ink))
  let bar(at) = box(
    width: 2.2pt,
    height: 6.5pt,
    fill: if at < known.steps { known.ink } else if level != "unrated" { known.ink.lighten(75%) },
    stroke: if level == "unrated" { 0.4pt + quiet-ink },
  )
  if level != "licence" {
    range(4).map(bar).join(h(1pt))
    h(4pt)
  }
  text(fill: known.ink, word)
}

#let line-of(one) = {
  let (kind, value) = one.pairs().first()
  if kind == "mono" { mono(value) } else if kind == "quiet" { quiet(value) } else if kind == "severity" {
    severity(value.level, value.word)
  } else { [#value] }
}
#let cell(lines) = lines.map(line-of).join(linebreak())

// The plain label first, the technical term small and grey beside it.
#let label-of(one) = {
  one.label
  if one.term != none [ #text(font: "IBM Plex Sans", size: 0.88em, weight: 400, quiet(one.term))]
}

#let facts(rows) = grid(
  columns: (32%, 1fr),
  column-gutter: 12pt,
  row-gutter: 7pt,
  ..rows.map(((label, value)) => (quiet(label-of(label)), cell(value))).flatten(),
)

#let data-table(widths: (), head: (), rows: ()) = {
  set text(size: 8.5pt)
  set par(leading: 0.5em)
  set table.cell(breakable: false)
  table(
    columns: widths.map(width => width * 1fr),
    inset: (x, y) => (left: if x == 0 { 0pt } else { 5pt }, right: 5pt, y: 5pt),
    align: left + top,
    stroke: (_, y) => if y > 0 { (top: hairline) },
    table.header(repeat: true, ..head.map(one => bold(label-of(one)))),
    ..rows.map(row => row.map(cell)).flatten(),
  )
}

#let block-of(one) = {
  let (kind, value) = one.pairs().first()
  if kind == "paragraph" { par[#value] } else if kind == "list" {
    list(..value.map(item => [#item]))
  } else if kind == "facts" { facts(value) } else { data-table(..value) }
}

#let section(one) = {
  heading(level: 2, label-of(one.heading))
  one.blocks.map(block-of).join()
}

// The page of every report: A4 or US Letter, and the footer with the ID, the window, the time and the number.
#let report(title: "", footer: (:), body) = {
  set document(title: title)
  set page(
    paper: sys.inputs.at("paper", default: "a4"),
    margin: (x: 18mm, top: 18mm, bottom: 22mm),
    footer: {
      set text(size: 7.5pt, fill: quiet-ink)
      line(length: 100%, stroke: hairline)
      v(-4pt)
      grid(
        columns: (1fr, auto),
        column-gutter: 12pt,
        [Report #mono(footer.report_id) \ #footer.window · Made #footer.made],
        context [Page #counter(page).display() of #counter(page).final().first()],
      )
    },
  )
  set text(font: "IBM Plex Sans", size: 9.5pt, fill: ink, lang: "en", region: "GB", hyphenate: false)
  set par(leading: 0.62em, spacing: 0.9em)
  set list(marker: quiet("–"), spacing: 0.7em)
  show heading: set text(font: "IBM Plex Sans SmBld", weight: 600)
  show heading.where(level: 1): set text(size: 17pt)
  show heading.where(level: 2): it => block(above: 20pt, below: 9pt, sticky: true, text(size: 12pt, it.body))
  show regex("\S{13,}"): it => in-pieces(it.text)
  body
}
