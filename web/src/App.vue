<template>
  <div v-if="!state.user && route.path === '/login'">
    <router-view />
  </div>
  <div v-else class="app-shell">
    <header class="topbar">
      <div class="topbar-left">
        <button class="btn btn-sm mobile-menu-btn" @click="drawerOpen = !drawerOpen">☰</button>
        <div class="brand">
          <span class="brand-badge">R4</span>
          <span>R4 Console</span>
        </div>
        <span class="status-pill" :class="{ degraded: state.health !== 'healthy' }">
          <span class="dot" :class="{ warn: state.health !== 'healthy' }"></span>
          {{ state.health === 'healthy' ? t('healthy') : t('degraded') }}
        </span>
      </div>
      <div class="topbar-right">
        <select class="select" style="width: auto; padding: 4px 8px" :value="currentLang" @change="onLang">
          <option value="en">EN</option>
          <option value="zh">中文</option>
          <option value="ru">RU</option>
        </select>
        <button class="btn btn-sm" @click="toggleTheme" :title="theme === 'dark' ? 'Light theme' : 'Dark theme'">
          {{ theme === 'dark' ? '◐' : '◑' }}
        </button>
        <span v-if="state.user" style="font-size: 13px; color: var(--text-muted)">{{ state.user.username }} ({{ state.user.role }})</span>
        <button v-if="state.user" class="btn btn-sm" @click="logout">{{ t('logout') }}</button>
      </div>
    </header>

    <div class="workspace">
      <aside class="sidebar" :class="{ open: drawerOpen }" @click="drawerOpen = false">
        <router-link v-for="item in navItems" :key="item.to" :to="item.to" class="nav-link">
          <span style="width: 18px; text-align: center">{{ item.icon }}</span>
          <span>{{ t(item.label) }}</span>
        </router-link>
      </aside>
      <main class="main-content">
        <router-view />
      </main>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api, state } from './api/client'
import { currentLang, setLang, t, type Lang } from './i18n/messages'

const route = useRoute()
const router = useRouter()
const drawerOpen = ref(false)
const theme = ref(localStorage.getItem('r4_theme') || 'dark')

const navItems = [
  { to: '/', icon: '◈', label: 'dashboard' },
  { to: '/nodes', icon: '⬡', label: 'nodes' },
  { to: '/inbounds', icon: '↘', label: 'inbounds' },
  { to: '/outbounds', icon: '↗', label: 'outbounds' },
  { to: '/routing', icon: '⇄', label: 'routing' },
  { to: '/relays', icon: '⇶', label: 'relays' },
  { to: '/users', icon: '◎', label: 'users' },
  { to: '/subscriptions', icon: '▤', label: 'subscriptions' },
  { to: '/yaml-editor', icon: '⌘', label: 'yamlEditor' },
  { to: '/monitoring', icon: '∿', label: 'monitoring' },
  { to: '/probes', icon: '◉', label: 'probes' },
  { to: '/security', icon: '⛨', label: 'security' },
  { to: '/certificates', icon: '✓', label: 'certificates' },
  { to: '/audit-logs', icon: '≡', label: 'auditLogs' },
  { to: '/settings', icon: '⚙', label: 'settings' },
]

function onLang(ev: Event) {
  setLang((ev.target as HTMLSelectElement).value as Lang)
}

function toggleTheme() {
  theme.value = theme.value === 'dark' ? 'light' : 'dark'
  document.documentElement.setAttribute('data-theme', theme.value)
  localStorage.setItem('r4_theme', theme.value)
}

async function logout() {
  await api('/auth/logout', { method: 'POST' }).catch(() => {})
  state.user = null
  router.push('/login')
}
</script>
