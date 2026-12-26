---
colors:
  ink: '#0B0F0C'
  ink-2: '#171D19'
  ink-line: '#252C27'
  side-text: '#C9D0CB'
  side-muted: '#8C968F'
  on-ink: '#FFFFFF'
  lime: '#C8F169'
  lime-hover: '#B8E35A'
  lime-wash: '#F1FADF'
  lime-ring: '#DCEFB4'
  forest: '#1F3B33'
  forest-2: '#2C5246'
  forest-3: '#3B5C50'
  forest-wash: '#E8EFEC'
  forest-ink: '#1F3B33'
  sage: '#A9BDB5'
  sage-hi: '#DCE7E2'
  on-forest: '#FFFFFF'
  canvas: '#FFFFFF'
  paper: '#F5F6F3'
  chip: '#ECEEEA'
  chip-hover: '#E3E6E1'
  row-hover: '#EEF0EB'
  rule: '#E6E8E3'
  text: '#121814'
  text-2: '#56615B'
  text-3: '#5F6963'
  clay: '#9A4A2E'
  clay-wash: '#F8EDE7'
  clay-dot: '#C9765A'
  amber: '#855A14'
  amber-dot: '#D2A24C'
  slate: '#4A5E6B'
  slate-dot: '#8FA39A'
  field-border: '#737D77'
  focus: '#1F3B33'
  scroll-thumb: '#848E88'
  scrim: '#0B0F0C6B'
  sel-chip: '#FFFFFF17'
  sprout-ring: '#F1FADF99'
  shadow-far: '#1218142E'
  shadow-near: '#12181414'
  dq: '#4E4A9C'
  dq-muted: '#66637F'
  dq-wash: '#ECEBF5'
  print-page: '#FFFFFF'
  print-text: '#1A1A1A'
  print-text-2: '#555555'
  print-rule: '#D0D0D0'
  print-critical: '#9A4A2E'
  print-high: '#855A14'
  print-medium: '#4A5E6B'
  print-low: '#1F3B33'
  print-dq: '#4E4A9C'
  ink-dark: '#070A08'
  ink-2-dark: '#151C18'
  ink-line-dark: '#242D28'
  side-text-dark: '#C9D0CB'
  side-muted-dark: '#8C968F'
  on-ink-dark: '#EEF3EF'
  lime-dark: '#C8F169'
  lime-hover-dark: '#B8E35A'
  lime-wash-dark: '#1C2618'
  lime-ring-dark: '#2C3B21'
  forest-dark: '#285443'
  forest-2-dark: '#5E9C82'
  forest-3-dark: '#33604F'
  forest-wash-dark: '#1B2B24'
  forest-ink-dark: '#8CCBAB'
  sage-dark: '#B4D2C5'
  sage-hi-dark: '#DCE9E3'
  on-forest-dark: '#EEF3EF'
  canvas-dark: '#131A16'
  paper-dark: '#0F1512'
  chip-dark: '#1F2823'
  chip-hover-dark: '#29332D'
  row-hover-dark: '#151D19'
  rule-dark: '#27312B'
  text-dark: '#E2E8E4'
  text-2-dark: '#A8B3AC'
  text-3-dark: '#8E9A93'
  clay-dark: '#EBA387'
  clay-wash-dark: '#2C1E18'
  clay-dot-dark: '#D9876A'
  amber-dark: '#E2BC72'
  amber-dot-dark: '#D8AE5E'
  slate-dark: '#A9BCC8'
  slate-dot-dark: '#7F948B'
  field-border-dark: '#748079'
  focus-dark: '#C8F169'
  scroll-thumb-dark: '#66736B'
  scrim-dark: '#0000009E'
  sel-chip-dark: '#FFFFFF14'
  sprout-ring-dark: '#1C261899'
  shadow-far-dark: '#0000008C'
  shadow-near-dark: '#00000059'
  dq-dark: '#A9A6E8'
  dq-muted-dark: '#9C9AB8'
  dq-wash-dark: '#23233A'
  print-page-dark: '#FFFFFF'
  print-text-dark: '#1A1A1A'
  print-text-2-dark: '#555555'
  print-rule-dark: '#D0D0D0'
  print-critical-dark: '#9A4A2E'
  print-high-dark: '#855A14'
  print-medium-dark: '#4A5E6B'
  print-low-dark: '#1F3B33'
  print-dq-dark: '#4E4A9C'
rounded:
  xs: 3px
  sm: 4px
  DEFAULT: 4px
  md: 6px
  lg: 10px
  pill: 999px
  full: 9999px
spacing:
  sidebar-width: 252px
  list-width: 376px
  list-width-issues: 500px
  list-width-reports: 420px
  list-gutter: 32px
  detail-cell-x: 34px
  detail-cell-y: 30px
  row-y: 17px
  row-y-issues: 14px
  row-y-summary: 12px
  nav-item-height: 54px
  tab-height: 64px
  button-height: 42px
  button-height-sm: 32px
  button-height-wide: 54px
  field-height: 42px
  query-height: 44px
  pager-button: 32px
  table-cell-y: 12px
---

# Design tokens

### shadcn mapping

| shadcn variable                                             | Supply Chain role                                          |
| ----------------------------------------------------------- | ---------------------------------------------------------- |
| `--background`, `--card`, `--popover`                       | {colors.canvas}                                            |
| `--foreground`, `--card-foreground`, `--popover-foreground` | {colors.text}                                              |
| `--primary` / `--primary-foreground`                        | {colors.lime} / {colors.ink}                               |
| `--secondary` / `--secondary-foreground`                    | {colors.chip} / {colors.text}                              |
| `--muted` / `--muted-foreground`                            | {colors.chip} / {colors.text-2}                            |
| `--accent` / `--accent-foreground`                          | {colors.row-hover} / {colors.text}                         |
| `--destructive`                                             | {colors.clay}                                              |
| `--destructive-foreground`                                  | {colors.canvas}                                            |
| `--border`                                                  | {colors.rule}                                              |
| `--input`                                                   | {colors.field-border}                                      |
| `--ring`                                                    | {colors.focus}                                             |
| `--chart-1` … `--chart-3`                                   | {colors.forest-ink}, {colors.forest-2}, {colors.slate-dot} |
| `--chart-4`                                                 | {colors.sage}                                              |
| `--chart-5`                                                 | {colors.text-3}                                            |
| `--sidebar` / `--sidebar-foreground`                        | {colors.ink} / {colors.side-text}                          |
| `--sidebar-primary` / `--sidebar-primary-foreground`        | {colors.lime} / {colors.ink}                               |
| `--sidebar-accent` / `--sidebar-border` / `--sidebar-ring`  | {colors.ink-2} / {colors.ink-line} / {colors.lime}         |
| `--sidebar-accent-foreground`                               | {colors.on-ink}                                            |

The tokens that `theme.css` must ship. `tokens.test.ts` compares the two. The source is DESIGN.md in the private
plans: change it there first, then here.
