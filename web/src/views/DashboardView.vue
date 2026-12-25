<template>
  <div>
    <div class="page-header">
      <div>
        <h1 class="page-title">{{ t('overview') }}</h1>
        <p class="page-subtitle">Controller v{{ data.controller_ver || '2.0.0' }} · Management plane isolated from proxy data plane</p>
      </div>
      <button class="btn" @click="load">{{ t('refresh') }}</button>
    </div>

    <div class="grid-cards">
      <div class="card">
        <div class="stat-label">{{ t('nodes') }}</div>
        <div class="stat-value">{{ data.total_nodes ?? 0 }}</div>
        <div class="stat-hint">Managed hosts</div>
      </div>
      <div class="card">
        <div class="stat-label">{{ t('online') }}</div>
        <div class="stat-value" style="color: var(--ok)">{{ data.online_nodes ?? 0 }}</div>
        <div class="stat-hint">mTLS / Reverse tunnel</div>
      </div>
      <div class="card">
        <div class="stat-label">{{ t('routes') }}</div>
        <div class="stat-value" style="color: var(--accent)">{{ data.routes_count ?? 0 }}</div>
        <div class="stat-hint">Active routing & IX lines</div>
      </div>
      <div class="card">
        <div class="stat-label">{{ t('subscriptions') }}</div>
        <div class="stat-value">{{ data.subs_count ?? 0 }}</div>
        <div class="stat-hint">Mihomo YAML feeds</div>
      </div>
    </div>

    <div class="card" style="margin-bottom: 18px">
      <div style="font-weight: 600; margin-bottom: 12px">{{ t('trafficHistory') }}</div>
      <div ref="chartEl" style="width: 100%; height: 260px"></div>
    </div>

    <div class="card">
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px">
        <div style="font-weight: 600">{{ t('alerts') }}</div>
        <button v-if="data.alerts?.length" class="btn btn-sm" @click="ackAll">Acknowledge all</button>
      </div>
      <div v-if="!data.alerts?.length" style="color: var(--text-muted); font-size: 13px">No active alerts.</div>
      <div v-for="a in data.alerts" :key="a.id" style="display: flex; align-items: center; justify-content: space-between; padding: 8px 0; border-bottom: 1px solid var(--border)">
        <div style="display: flex; align-items: center; gap: 10px">
          <span class="dot" :class="a.severity === 'critical' ? 'err' : a.severity === 'warning' ? 'warn' : ''"></span>
          <strong>{{ a.source }}</strong>
          <span style="color: var(--text-muted)">{{ a.title }} — {{ a.message }}</span>
        </div>
        <span style="font-size: 12px; color: var(--text-muted)">{{ formatTime(a.created_at) }}</span>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { onMounted, onUnmounted, ref, watch } from 'vue'
import * as echarts from 'echarts'
import { api, state } from '../api/client'
import { t } from '../i18n/messages'

const data = ref<any>({ alerts: [], latency_history: [] })
const chartEl = ref<HTMLElement | null>(null)
let chart: echarts.ECharts | null = null

async function load() {
  const res = await api('/dashboard')
  data.value = res
  state.health = res.status === 'healthy' ? 'healthy' : 'degraded'
  state.unreadAlerts = res.unread_alerts || 0
  renderChart()
}

function renderChart() {
  if (!chartEl.value) return
  if (!chart) chart = echarts.init(chartEl.value)
  const pts = data.value.latency_history || []
  const labels = pts.length ? pts.map((p: any) => p.time.slice(11, 19)) : ['00:00', '00:10', '00:20', '00:30']
  const vals = pts.length ? pts.map((p: any) => p.latency_ms) : [0, 0, 0, 0]
  chart.setOption({
    tooltip: { trigger: 'axis' },
    grid: { left: 44, right: 18, top: 18, bottom: 28 },
    xAxis: { type: 'category', data: labels, axisLabel: { color: '#94a3b8' }, axisLine: { lineStyle: { color: '#334155' } } },
    yAxis: { type: 'value', name: 'ms', axisLabel: { color: '#94a3b8' }, splitLine: { lineStyle: { color: 'rgba(148,163,184,0.12)' } } },
    series: [{
      name: 'Latency (ms)',
      type: 'line',
      smooth: true,
      data: vals,
      lineStyle: { color: '#38bdf8', width: 2.5 },
      areaStyle: { color: 'rgba(56,189,248,0.14)' },
      itemStyle: { color: '#38bdf8' },
    }],
  })
}

async function ackAll() {
  await api('/alerts', { method: 'POST', body: JSON.stringify({ id: 'all' }) })
  await load()
}

function formatTime(s: string) {
  return s ? s.replace('T', ' ').slice(0, 19) : ''
}

watch(() => state.lastEvent, (ev) => {
  if (ev && ['node_status', 'failover_event', 'probe_sample'].includes(ev.type)) {
    load()
  }
})

const onResize = () => chart?.resize()
onMounted(() => { load(); window.addEventListener('resize', onResize) })
onUnmounted(() => { window.removeEventListener('resize', onResize); chart?.dispose() })
</script>
