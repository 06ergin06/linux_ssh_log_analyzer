import { useState } from 'react'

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

export default function LogInput({ onPredict, predicting, result }) {
  const [raw, setRaw] = useState('')

  function submit(event) {
    event.preventDefault()
    if (raw.trim()) onPredict(raw.trim())
  }

  return (
    <div className="panel">
      <h2 className="mb-3 text-base font-semibold text-white">Yeni SSH Logu Tahmin Et</h2>
      <form onSubmit={submit}>
        <textarea
          value={raw}
          onChange={(event) => setRaw(event.target.value)}
          rows={5}
          placeholder="Jun 15 09:00:01 sunucu sshd[1234]: Failed password for invalid user root from 203.0.113.99 port 22 ssh2"
          className="input w-full font-mono"
        />
        <div className="mt-3 text-right">
          <button type="submit" disabled={predicting} className="btn text-green-400">
            {predicting ? 'Tahmin ediliyor...' : 'Tahmin Et'}
          </button>
        </div>
      </form>
      <Result result={result} />
    </div>
  )
}
