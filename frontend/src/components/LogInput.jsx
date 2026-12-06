import { useState } from 'react'

function ResultBox({ result }) {
  if (!result.ok) {
    return (
      <div className="mt-4 rounded-md border border-neutral-700 bg-neutral-950 p-3 text-sm">
        <span className="text-neutral-500">Hata: </span>
        {result.data.error}
      </div>
    )
  }

  const data = result.data

  if (data.results) {
    const anomalies = data.results.filter((row) => row.prediction === 'anomaly').length
    return (
      <div className="mt-4 rounded-md border border-neutral-700 bg-neutral-950 p-3 text-sm">
        {data.processed} log işlendi, {anomalies} anomali tespit edildi.
      </div>
    )
  }

  const anomaly = data.prediction === 'anomaly'
  return (
    <div className={'mt-4 rounded-md border bg-neutral-950 p-3 text-sm ' + (anomaly ? 'border-red-500' : 'border-green-500')}>
      <div className={'text-base font-bold ' + (anomaly ? 'text-red-400' : 'text-green-400')}>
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
    const text = raw.trim()
    if (!text) return
    onPredict(text)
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
            className="rounded-md border border-neutral-700 bg-neutral-800 px-4 py-2 text-sm font-semibold text-green-400 disabled:opacity-50"
          >
            {predicting ? 'Tahmin ediliyor...' : 'Tahmin Et'}
          </button>
        </div>
      </form>
      {result && <ResultBox result={result} />}
    </div>
  )
}
