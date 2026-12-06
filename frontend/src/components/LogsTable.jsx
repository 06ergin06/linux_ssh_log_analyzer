const RISK_COLORS = {
  LOW: 'text-green-400',
  MEDIUM: 'text-amber-400',
  HIGH: 'text-orange-400',
  CRITICAL: 'text-red-400',
}

const COLUMNS = ['ID', 'Zaman', 'Kaynak IP', 'Kullanıcı', 'Olay', 'Tahmin', 'Olasılık', 'Risk', 'Sonuç Kontrolü', 'İşlem']

function ResultControl({ label, anomaly }) {
  if (!label) return <span className="text-neutral-500">-</span>
  const agree = (label === 'brute_force') === anomaly
  return agree ? <span className="text-green-400">Doğru</span> : <span className="text-red-400">Hatalı</span>
}

export default function LogsTable({ rows, filter, onFilterChange, onRetrain, retraining, onClear, onLabel, onDelete }) {
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <select
          value={filter}
          onChange={(event) => onFilterChange(event.target.value)}
          className="rounded-md border border-neutral-700 bg-neutral-900 px-3 py-2 text-sm text-neutral-200"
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

        <button
          onClick={onClear}
          className="rounded-md border border-red-500/60 bg-neutral-800 px-3 py-2 text-sm font-semibold text-red-400"
        >
          Testleri Temizle
        </button>

        <span className="ml-auto text-xs text-neutral-500">{rows.length} kayıt</span>
      </div>

      <div className="overflow-x-auto rounded-lg border border-neutral-800 bg-neutral-900">
        <table className="min-w-full text-left text-sm">
          <thead className="bg-neutral-950 text-neutral-500">
            <tr>
              {COLUMNS.map((column) => (
                <th key={column} className="whitespace-nowrap px-3 py-2 font-medium">
                  {column}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.length === 0 && (
              <tr>
                <td colSpan={COLUMNS.length} className="px-3 py-6 text-center text-neutral-500">
                  Henüz test kaydı yok.
                </td>
              </tr>
            )}
            {rows.map((row) => {
              const anomaly = row.model_prediction === 'anomaly'
              const probability = row.anomaly_probability == null ? '-' : (row.anomaly_probability * 100).toFixed(1) + '%'
              const risk = row.risk_level || '-'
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
                    <ResultControl label={row.label} anomaly={anomaly} />
                  </td>
                  <td className="whitespace-nowrap px-3 py-2">
                    <button onClick={() => onLabel(row.log_id, 'normal')} className="mr-1 rounded border border-neutral-700 px-2 py-1 text-xs text-neutral-300">
                      Normal
                    </button>
                    <button onClick={() => onLabel(row.log_id, 'brute_force')} className="mr-1 rounded border border-neutral-700 px-2 py-1 text-xs text-neutral-300">
                      Anomali
                    </button>
                    <button onClick={() => onDelete(row.log_id)} className="rounded border border-red-500/60 px-2 py-1 text-xs text-red-400">
                      Sil
                    </button>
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
