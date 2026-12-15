import { CalendarDays } from "lucide-react"

export interface DateRange {
  from: string
  to: string
}

export const emptyDateRange: DateRange = { from: "", to: "" }
export const millisecondsPerDay = 86_400_000
const maxCalendarDates = 366

export function invalidDateRange(start: string, end: string) {
  return Boolean(start && end && (start > end || Date.parse(end) - Date.parse(start) >= maxCalendarDates * millisecondsPerDay))
}

function utcDay(value: string, nextDay = false) {
  if (!value) return undefined
  const date = new Date(`${value}T00:00:00Z`)
  if (!Number.isFinite(date.getTime()) || date.toISOString().slice(0, 10) !== value) return ""
  if (nextDay) date.setUTCDate(date.getUTCDate() + 1)
  return date.toISOString()
}

export function utcDateBounds(range: DateRange) {
  return { from: utcDay(range.from), to: utcDay(range.to, true) }
}

export function DateRangeFilter({ value, onChange }: { value: DateRange; onChange: (value: DateRange) => void }) {
  return <details className="date-range">
    <summary className="control-button"><CalendarDays size={15} aria-hidden />{value.from || value.to ? "Date range set" : "Date range"}</summary>
    <div className="date-range-fields">
      <label>From (UTC)<input type="date" value={value.from} max={value.to || undefined} onChange={(event) => onChange({ ...value, from: event.target.value })} /></label>
      <label>Through (UTC)<input type="date" value={value.to} min={value.from || undefined} onChange={(event) => onChange({ ...value, to: event.target.value })} /></label>
      {value.from && value.to && value.from > value.to && <p role="alert">Choose an end date on or after the start date.</p>}
      <button type="button" className="control-button" onClick={() => onChange(emptyDateRange)} disabled={!value.from && !value.to}>Clear dates</button>
    </div>
  </details>
}
