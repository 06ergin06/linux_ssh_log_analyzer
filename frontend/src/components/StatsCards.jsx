export default function StatsCards({ stats }) {
  const f1 = stats?.latest_model_run ? Number(stats.latest_model_run.f1_score).toFixed(4) : '-'
  const critical = stats ? stats.risk_breakdown.find((row) => row.risk_level === 'CRITICAL')?.count ?? 0 : '-'

  const cards = [
    { label: 'Toplam Log', value: stats ? stats.total_logs : '-', color: 'text-white' },
    { label: 'Model F1 Skoru', value: f1, color: 'text-green-400' },
    { label: 'Kritik Alarm', value: critical, color: 'text-red-400' },
  ]

  return (
    <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
      {cards.map((card) => (
        <div key={card.label} className="card">
          <div className="label">{card.label}</div>
          <div className={'mt-1 text-2xl font-bold ' + card.color}>{card.value}</div>
        </div>
      ))}
    </div>
  )
}
