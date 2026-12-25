<template>
  <div>
    <div class="page-header">
      <div><h1 class="page-title">{{ t('monitoring') }}</h1><p class="page-subtitle">Lightweight server resource telemetry collected by R4 Go Agents (target idle 8–20 MB).</p></div>
      <button class="btn" @click="load">{{ t('refresh') }}</button>
    </div>
    <div class="grid-cards">
      <div v-for="n in nodes" :key="n.id" class="card">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px">
          <strong>{{ n.icon }} {{ n.name }}</strong>
          <span class="badge" :class="n.status === 'online' ? 'badge-ok' : 'badge-err'">{{ n.status }}</span>
        </div>
        <div style="font-size: 13px; color: var(--text-muted)">
          <div>CPU: <strong style="color: var(--text)">{{ n.metrics?.cpu_percent?.toFixed(1) ?? '—' }}%</strong></div>
          <div>RAM: <strong style="color: var(--text)">{{ n.metrics?.mem_percent?.toFixed(1) ?? '—' }}%</strong> ({{ n.metrics?.mem_used_mb ?? 0 }} / {{ n.metrics?.mem_total_mb ?? 0 }} MB)</div>
          <div>Disk: <strong style="color: var(--text)">{{ n.metrics?.disk_percent?.toFixed(1) ?? '—' }}%</strong></div>
          <div>Load (1m): <strong style="color: var(--text)">{{ n.metrics?.load_avg_1 ?? '—' }}</strong></div>
        </div>
      </div>
    </div>
  </div>
</template>
<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { api } from '../api/client'
import { t } from '../i18n/messages'
const nodes = ref<any[]>([])
async function load() { nodes.value = (await api('/monitoring')).nodes || [] }
onMounted(load)
</script>
