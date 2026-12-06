import { useEffect, useState } from 'react'

const RISK_COLORS = {
  LOW: 'text-green-400',
  MEDIUM: 'text-amber-400',
  HIGH: 'text-orange-400',
  CRITICAL: 'text-red-400',
}

const HEADERS = ['ID', 'Zaman', 'Kaynak IP', 'Kullanıcı', 'Olay', 'Tahmin', 'Olasılık', 'Risk', 'Sonuç Kontrolü', 'İşlem']

function StatsCards({ stats }) {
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
        <div key={card.label} className="rounded-lg border border-neutral-800 bg-neutral-900 px-5 py-4">
          <div className="text-xs uppercase tracking-wide text-neutral-500">{card.label}</div>
          <div className={'mt-1 text-2xl font-bold ' + card.color}>{card.value}</div>
        </div>
      ))}
    </div>
  )
}

function Result({ result }) {
  if (!result) return null
  if (!result.ok) return <div className="mt-4 text-sm text-neutral-400">Hata: {result.data.error}</div>

  const data = result.data
  if (data.results) {
    const anomalies = data.results.filter((row) => row.prediction === 'anomaly').length
    return <div className="mt-4 text-sm">{data.processed} log işlendi, {anomalies} anomali tespit edildi.</div>
  }

  const anomaly = data.prediction === 'anomaly'
  return (
    <div className={'mt-4 rounded-md border p-3 text-sm ' + (anomaly ? 'border-red-500' : 'border-green-500')}>
      <div className={'font-bold ' + (anomaly ? 'text-red-400' : 'text-green-400')}>
        {anomaly ? 'ANOMALİ' : 'NORMAL'}
      </div>
      <div className="text-neutral-400">Anomali olasılığı: {(data.anomaly_probability * 100).toFixed(2)}%</div>
      <div className="text-neutral-400">Risk seviyesi: {data.risk_level}</div>
    </div>
  )
}

function LogInput({ onPredict, predicting, result }) {
  const [raw, setRaw] = useState('')

  function submit(event) {
    event.preventDefault()
    if (raw.trim()) onPredict(raw.trim())
  }

  return (
    <div className="rounded-lg border border-neutral-800 bg-neutral-900 p-5">
      <h2 className="mb-3 text-base font-semibold text-white">Yeni SSH Logu Tahmin Et</h2>
      <form onSubmit={submit}>
        <textarea
          value={raw}
          onChange={(event) => setRaw(event.target.value)}
          rows={5}
          placeholder="Jun 15 09:00:01 sunucu sshd[1234]: Failed password for invalid user root from 203.0.113.99 port 22 ssh2"
          className="w-full rounded-md border border-neutral-700 bg-neutral-950 p-3 font-mono text-sm text-neutral-200 outline-none focus:border-green-500"
        />
        <div className="mt-3 text-right">
          <button
            type="submit"
            disabled={predicting}
            className="rounded-md border border-neutral-700 bg-neutral-800 px-3 py-2 text-sm font-semibold text-green-400 disabled:opacity-50"
          >
            {predicting ? 'Tahmin ediliyor...' : 'Tahmin Et'}
          </button>
        </div>
      </form>
      <Result result={result} />
    </div>
  )
}

function LogsTable({ rows, filter, onFilter, onRetrain, retraining, onClear, onLabel, onDelete }) {
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <select
          value={filter}
          onChange={(event) => onFilter(event.target.value)}
          className="rounded-md border border-neutral-700 bg-neutral-950 px-3 py-2 text-sm text-neutral-200"
        >
          <option value="">Tüm Testler</option>
          <option value="anomaly">Sadece Anomaliler</option>
          <option value="CRITICAL">CRITICAL</option>
          <option value="HIGH">HIGH</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="LOW">LOW</option>
        </select>
        <button
          onClick={onRetrain}
          disabled={retraining}
          className="rounded-md border border-neutral-700 bg-neutral-800 px-3 py-2 text-sm font-semibold text-neutral-200 disabled:opacity-50"
        >
          {retraining ? 'Eğitiliyor...' : 'Modeli Yeniden Eğit'}
        </button>
        <button onClick={onClear} className="rounded-md border border-neutral-700 bg-neutral-800 px-3 py-2 text-sm font-semibold text-red-400">
          Testleri Temizle
        </button>
        <span className="ml-auto text-xs text-neutral-500">{rows.length} kayıt</span>
      </div>

      <div className="overflow-x-auto rounded-lg border border-neutral-800 bg-neutral-900">
        <table className="min-w-full text-left text-sm">
          <thead className="bg-neutral-950 text-neutral-500">
            <tr>
              {HEADERS.map((header) => (
                <th key={header} className="whitespace-nowrap px-3 py-2 font-medium">{header}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.length === 0 && (
              <tr>
                <td colSpan={HEADERS.length} className="px-3 py-6 text-center text-neutral-500">
                  Henüz test kaydı yok.
                </td>
              </tr>
            )}
            {rows.map((row) => {
              const anomaly = row.model_prediction === 'anomaly'
              const probability = row.anomaly_probability == null ? '-' : (row.anomaly_probability * 100).toFixed(1) + '%'
              const risk = row.risk_level || '-'
              const agree = row.label ? (row.label === 'brute_force') === anomaly : null
              return (
                <tr key={row.log_id} className="border-t border-neutral-800">
                  <td className="px-3 py-2">{row.log_id}</td>
                  <td className="whitespace-nowrap px-3 py-2">{new Date(row.timestamp).toLocaleString('tr-TR')}</td>
                  <td className="px-3 py-2">{row.source_ip}</td>
                  <td className="px-3 py-2">{row.username}</td>
                  <td className="px-3 py-2">{row.event_type}</td>
                  <td className={'px-3 py-2 font-semibold ' + (anomaly ? 'text-red-400' : 'text-green-400')}>
                    {anomaly ? 'ANOMALİ' : 'NORMAL'}
                  </td>
                  <td className="px-3 py-2">{probability}</td>
                  <td className={'px-3 py-2 font-semibold ' + (RISK_COLORS[risk] || 'text-neutral-400')}>{risk}</td>
                  <td className="px-3 py-2">
                    {agree === null ? '-' : agree ? <span className="text-green-400">Doğru</span> : <span className="text-red-400">Hatalı</span>}
                  </td>
                  <td className="whitespace-nowrap px-3 py-2">
                    <button onClick={() => onLabel(row.log_id, 'normal')} className="mr-1 rounded border border-neutral-700 px-2 py-1 text-xs">Normal</button>
                    <button onClick={() => onLabel(row.log_id, 'brute_force')} className="mr-1 rounded border border-neutral-700 px-2 py-1 text-xs">Anomali</button>
                    <button onClick={() => onDelete(row.log_id)} className="rounded border border-red-500/60 px-2 py-1 text-xs text-red-400">Sil</button>
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
    </div>
  )
}

export default function App() {
  const [stats, setStats] = useState(null)
  const [rows, setRows] = useState([])
  const [filter, setFilter] = useState('')
  const [result, setResult] = useState(null)
  const [busy, setBusy] = useState('')

  async function loadStats() {
    setStats(await (await fetch('/api/stats')).json())
  }

  async function loadTests(active = filter) {
    let url = '/api/tests?limit=100'
    if (active === 'anomaly') url += '&only_anomalies=true'
    else if (active) url += '&risk_level=' + active
    setRows(await (await fetch(url)).json())
  }

  async function refresh() {
    await loadStats()
    await loadTests()
  }

  useEffect(() => {
    loadStats()
  }, [])

  useEffect(() => {
    loadTests(filter)
  }, [filter])

  async function predict(raw) {
    setBusy('predict')
    const res = await fetch('/api/logs', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ raw_log: raw }),
    })
    const data = await res.json()
    setResult({ ok: res.ok, data })
    setBusy('')
    if (res.ok) refresh()
  }

  async function retrain() {
    setBusy('retrain')
    await fetch('/api/ml/run', { method: 'POST' })
    await refresh()
    setBusy('')
  }

  async function label(id, value) {
    await fetch(`/api/logs/${id}/label`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ label: value }),
    })
    refresh()
  }

  async function remove(id) {
    await fetch(`/api/logs/${id}`, { method: 'DELETE' })
    refresh()
  }

  async function clearTests() {
    await fetch('/api/logs/realtime', { method: 'DELETE' })
    refresh()
  }

  return (
    <div className="min-h-screen bg-neutral-950 text-neutral-200">
      <div className="mx-auto max-w-6xl space-y-6 px-4 py-8">
        <header>
          <h1 className="text-2xl font-bold text-white">SSH Log Anomali Tespit Sistemi</h1>
          <p className="text-sm text-neutral-500">PostgreSQL · Random Forest · gerçek zamanlı tahmin</p>
        </header>

        <StatsCards stats={stats} />
        <LogInput onPredict={predict} predicting={busy === 'predict'} result={result} />
        <LogsTable
          rows={rows}
          filter={filter}
          onFilter={setFilter}
          onRetrain={retrain}
          retraining={busy === 'retrain'}
          onClear={clearTests}
          onLabel={label}
          onDelete={remove}
        />
      </div>
    </div>
  )
}
