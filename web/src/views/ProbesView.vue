<template>
  <div>
    <div class="page-header">
      <div>
        <h1 class="page-title">{{ t('probes') }} & Line Topology</h1>
        <p class="page-subtitle">Heartbeat 15s · Metrics/TCP 30s · DNS/TLS/HTTPS/Relay 60s · Egress IP 5m · Cert 6h</p>
      </div>
      <div class="row-actions">
        <select class="select" style="width: auto" v-model="range" @change="loadHistory">
          <option value="1h">1 Hour</option>
          <option value="24h">24 Hours</option>
          <option value="7d">7 Days</option>
          <option value="30d">30 Days</option>
        </select>
        <button class="btn" @click="load">{{ t('refresh') }}</button>
      </div>
    </div>

    <div class="banner banner-warn">{{ t('probeDisclaimer') }}</div>

    <div class="split-pane">
      <div class="card">
        <div style="font-weight: 600; margin-bottom: 10px">Relay Topology</div>
        <div ref="topoEl" style="width: 100%; height: 280px"></div>
      </div>
      <div class="card">
        <div style="font-weight: 600; margin-bottom: 10px">Latency History {{ selectedLine ? '· ' + selectedLine.name : '' }}</div>
        <div ref="histEl" style="width: 100%; height: 220px"></div>
        <div style="display: flex; gap: 16px; flex-wrap: wrap; margin-top: 8px; font-size: 12.5px; color: var(--text-muted)">
          <span>Avg: <strong>{{ stats.avg_latency_ms ?? 0 }} ms</strong></span>
          <span>P95: <strong>{{ stats.p95_latency_ms ?? 0 }} ms</strong></span>
          <span>Jitter: <strong>{{ stats.jitter_ms ?? 0 }} ms</strong></span>
          <span>Loss: <strong>{{ stats.loss_pct ?? 0 }}%</strong></span>
          <span>Outages: <strong>{{ stats.outage_count ?? 0 }}</strong></span>
        </div>
      </div>
    </div>

    <div class="table-wrap" style="margin-top: 16px">
      <table>
        <thead><tr><th>Line</th><th>Entry → Exit</th><th>Latency</th><th>Loss</th><th>{{ t('status') }}</th><th>Inspect</th></tr></thead>
        <tbody>
          <tr v-if="!edges.length"><td colspan="6" style="text-align: center; color: var(--text-muted); padding: 20px">Add HK IX relay lines to populate topology monitoring.</td></tr>
          <tr v-for="e in edges" :key="e.line_id">
            <td><strong>{{ e.icon }} {{ e.name }}</strong></td>
            <td>{{ e.source }} → {{ e.target }}</td>
            <td>{{ e.latency_ms }} ms</td>
            <td>{{ e.loss_pct }}%</td>
            <td><span class="badge" :class="e.status === 'healthy' ? 'badge-ok' : e.status === 'failover' ? 'badge-warn' : 'badge-err'">{{ e.status }}</span></td>
            <td><button class="btn btn-sm" @click="selectLine(e)">History</button></td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>

<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import * as echarts from 'echarts'
import { api } from '../api/client'
import { t } from '../i18n/messages'

const edges = ref<any[]>([])
const range = ref('24h')
const selectedLine = ref<any>(null)
const stats = ref<any>({})
const topoEl = ref<HTMLElement | null>(null)
const histEl = ref<HTMLElement | null>(null)
let topoChart: echarts.ECharts | null = null
let histChart: echarts.ECharts | null = null

async function load() {
  const res = await api('/probes/topology')
  edges.value = res.edges || []
  renderTopo()
  await loadHistory()
}

function selectLine(e: any) {
  selectedLine.value = e
  loadHistory()
}

async function loadHistory() {
  const q = new URLSearchParams({ range: range.value })
  if (selectedLine.value) q.set('line_id', selectedLine.value.line_id)
  const res = await api(`/probes/history?${q.toString()}`)
  stats.value = res.stats || {}
  renderHist(res.samples || [])
}

function renderTopo() {
  if (!topoEl.value) return
  if (!topoChart) topoChart = echarts.init(topoEl.value)
  const nodesMap = new Map<string, any>()
  const links: any[] = []
  edges.value.forEach((e, idx) => {
    if (!nodesMap.has(e.source)) nodesMap.set(e.source, { name: e.source, x: 100, y: 150, symbolSize: 46, itemStyle: { color: '#38bdf8' } })
    if (!nodesMap.has(e.target)) nodesMap.set(e.target, {
      name: e.target,
      x: 340,
      y: 60 + idx * 60,
      symbolSize: 34,
      itemStyle: { color: e.status === 'healthy' ? '#10b981' : e.status === 'failover' ? '#f59e0b' : '#ef4444' },
    })
    links.push({
      source: e.source,
      target: e.target,
      label: { show: true, formatter: `${e.latency_ms}ms / ${e.loss_pct}%`, color: '#94a3b8' },
      lineStyle: { color: e.status === 'healthy' ? '#10b981' : e.status === 'failover' ? '#f59e0b' : '#ef4444', width: 2.5 },
    })
  })
  topoChart.setOption({
    series: [{
      type: 'graph',
      roam: false,
      label: { show: true, color: '#e2e8f0', position: 'bottom' },
      data: Array.from(nodesMap.values()),
      links,
      edgeSymbol: ['none', 'arrow'],
    }],
  })
}

function renderHist(samples: any[]) {
  if (!histEl.value) return
  if (!histChart) histChart = echarts.init(histEl.value)
  histChart.setOption({
    tooltip: { trigger: 'axis' },
    grid: { left: 42, right: 16, top: 14, bottom: 26 },
    xAxis: { type: 'category', data: samples.map(s => String(s.recorded_at).slice(11, 19)), axisLabel: { color: '#94a3b8' } },
    yAxis: { type: 'value', name: 'ms', axisLabel: { color: '#94a3b8' }, splitLine: { lineStyle: { color: 'rgba(148,163,184,0.12)' } } },
    series: [{ type: 'line', smooth: true, data: samples.map(s => s.latency_ms), lineStyle: { color: '#10b981' } }],
  })
}

const onResize = () => { topoChart?.resize(); histChart?.resize() }
onMounted(() => { load(); window.addEventListener('resize', onResize) })
onUnmounted(() => { window.removeEventListener('resize', onResize); topoChart?.dispose(); histChart?.dispose() })
</script>
