import { useEffect, useState } from 'react'
import StatsCards from './components/StatsCards'
import LogInput from './components/LogInput'
import LogsTable from './components/LogsTable'

export default function App() {
  const [stats, setStats] = useState(null)
  const [rows, setRows] = useState([])
  const [filter, setFilter] = useState('')
  const [result, setResult] = useState(null)
  const [predicting, setPredicting] = useState(false)
  const [retraining, setRetraining] = useState(false)

  async function loadStats() {
    const data = await (await fetch('/api/stats')).json()
    setStats(data)
  }

  async function loadTests(currentFilter = filter) {
    let url = '/api/tests?limit=100'
    if (currentFilter === 'anomaly') url += '&only_anomalies=true'
    else if (currentFilter) url += '&risk_level=' + currentFilter
    const data = await (await fetch(url)).json()
    setRows(data)
  }

  useEffect(() => {
    loadStats()
    loadTests('')
  }, [])

  useEffect(() => {
    loadTests(filter)
  }, [filter])

  async function predict(raw) {
    setPredicting(true)
    try {
      const res = await fetch('/api/logs', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ raw_log: raw }),
      })
      const data = await res.json()
      setResult({ ok: res.ok, data })
      if (res.ok) {
        loadStats()
        loadTests()
      }
    } finally {
      setPredicting(false)
    }
  }

  async function retrain() {
    setRetraining(true)
    try {
      await fetch('/api/ml/run', { method: 'POST' })
      await loadStats()
      await loadTests()
    } finally {
      setRetraining(false)
    }
  }

  async function label(id, value) {
    await fetch(`/api/logs/${id}/label`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ label: value }),
    })
    loadStats()
    loadTests()
  }

  async function remove(id) {
    await fetch(`/api/logs/${id}`, { method: 'DELETE' })
    loadStats()
    loadTests()
  }

  async function clearTests() {
    await fetch('/api/logs/realtime', { method: 'DELETE' })
    loadStats()
    loadTests()
  }

  return (
    <div className="min-h-screen bg-neutral-950 text-neutral-200">
      <div className="mx-auto max-w-6xl space-y-6 px-4 py-8">
        <header>
          <h1 className="text-2xl font-bold text-white">SSH Log Anomali Tespit Sistemi</h1>
          <p className="text-sm text-neutral-500">PostgreSQL · Random Forest · gerçek zamanlı tahmin</p>
        </header>

        <StatsCards stats={stats} />

        <LogInput onPredict={predict} predicting={predicting} result={result} />

        <LogsTable
          rows={rows}
          filter={filter}
          onFilterChange={setFilter}
          onRetrain={retrain}
          retraining={retraining}
          onClear={clearTests}
          onLabel={label}
          onDelete={remove}
        />
      </div>
    </div>
  )
}
