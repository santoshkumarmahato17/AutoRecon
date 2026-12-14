import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts"
import type { Count } from "../services/intelligence"

export const countLabel = (value: Count | undefined) => value == null ? "Unavailable" : new Intl.NumberFormat().format(value)
const label = (value: string) => value.replaceAll("_", " ")

export function Metrics({ data }: { data: readonly (readonly [string, Count])[] }) {
  return <dl className="intel-metrics">{data.map(([name, value]) => <div key={name}>
    <dt>{name}</dt><dd>{countLabel(value)}</dd>
  </div>)}</dl>
}

export function Chart({ title, values }: { title: string; values: readonly (readonly [string, Count])[] }) {
  const data = values.flatMap(([name, value]) => value == null ? [] : [{ name: label(name), value }])
  return <section className="intel-panel">
    <h2>{title}</h2>
    {data.some(({ value }) => value > 0) ? <div className="intel-chart" aria-hidden="true">
      <ResponsiveContainer width="100%" height="100%"><BarChart data={data} margin={{ left: -16, right: 12, top: 12 }}>
        <CartesianGrid vertical={false} stroke="#304859" /><XAxis dataKey="name" tick={false} />
        <YAxis allowDecimals={false} stroke="#a9bbc9" /><Tooltip contentStyle={{ background: "#15222d", color: "#e7f0f5" }} />
        <Bar dataKey="value" name="Records" fill="#5de2c5" radius={[5, 5, 0, 0]} isAnimationActive={false} />
      </BarChart></ResponsiveContainer>
    </div> : <p className="muted">No recorded values to plot.</p>}
    <dl className="intel-legend">{values.map(([name, value]) => <div key={name}><dt>{label(name)}</dt><dd>{countLabel(value)}</dd></div>)}</dl>
  </section>
}
