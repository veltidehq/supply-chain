// The Exposure report (DESIGN.md "Exposure report"): the question, the answer in words and what it covers come
// before any table. `exports/report.rs` makes every string.
#import "report.typ": mono, quiet, report, section

#let data = json("data.json")

#let asked = data.question
#show: report.with(title: data.title + ": " + asked.before + asked.subject + asked.after, footer: data.footer)

#quiet[Supply Chain · #data.title]
#v(4pt)
#heading(level: 1, asked.before + (if asked.is_id { mono(asked.subject) } else { asked.subject }) + asked.after)
#v(4pt)
#text(size: 12pt, data.answer)
#data.sections.map(section).join()
