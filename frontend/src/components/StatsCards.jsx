function Card({ label, value, valueClass }) {
  return (
    <div className="rounded-lg border border-neutral-800 bg-neutral-900 px-5 py-4">
      <div className="text-xs uppercase tracking-wide text-neutral-500">{label}</div>
      <div className={'mt-1 text-2xl font-bold ' + (valueClass || 'text-white')}>{value}</div>
    </div>
  )
}

export default function StatsCards({ stats }) {
  const total = stats ? stats.total_logs : '-'
  const f1 = stats && stats.latest_model_run ? Number(stats.latest_model_run.f1_score).toFixed(4) : '-'
  const crit = stats
    ? (stats.risk_breakdown.find((row) => row.risk_level === 'CRITICAL')?.count ?? 0)
    : '-'

  return (
    <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
      <Card label="Toplam Log" value={total} />
      <Card label="Model F1 Skoru" value={f1} valueClass="text-green-400" />
      <Card label="Kritik Alarm" value={crit} valueClass="text-red-400" />
    </div>
  )
}
