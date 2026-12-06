import { useEffect, useState } from 'react'
import StatsCards from './components/StatsCards'
import LogInput from './components/LogInput'
import LogsTable from './components/LogsTable'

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
