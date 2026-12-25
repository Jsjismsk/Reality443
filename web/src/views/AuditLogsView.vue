<template>
  <div>
    <div class="page-header">
      <div><h1 class="page-title">{{ t('auditLogs') }}</h1><p class="page-subtitle">Immutable trail of logins, config changes, failovers, and node bindings.</p></div>
      <button class="btn" @click="load">{{ t('refresh') }}</button>
    </div>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Detail</th><th>IP</th></tr></thead>
        <tbody>
          <tr v-if="!logs.length"><td colspan="6" style="text-align: center; color: var(--text-muted); padding: 24px">No audit entries yet.</td></tr>
          <tr v-for="l in logs" :key="l.id">
            <td><small>{{ l.created_at.replace('T', ' ').slice(0, 19) }}</small></td>
            <td>{{ l.actor }} <small style="color: var(--text-muted)">({{ l.role }})</small></td>
            <td><span class="badge badge-muted">{{ l.action }}</span></td>
            <td><code>{{ l.target }}</code></td>
            <td>{{ l.detail }}</td>
            <td><small>{{ l.ip }}</small></td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>
<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { api } from '../api/client'
import { t } from '../i18n/messages'
const logs = ref<any[]>([])
async function load() { logs.value = (await api('/audit-logs')).logs || [] }
onMounted(load)
</script>
