import { createRouter, createWebHashHistory } from 'vue-router'
import { state, checkSession } from './api/client'

import LoginView from './views/LoginView.vue'
import DashboardView from './views/DashboardView.vue'
import NodesView from './views/NodesView.vue'
import InboundsView from './views/InboundsView.vue'
import OutboundsView from './views/OutboundsView.vue'
import RoutingView from './views/RoutingView.vue'
import RelaysView from './views/RelaysView.vue'
import UsersView from './views/UsersView.vue'
import SubscriptionsView from './views/SubscriptionsView.vue'
import YamlEditorView from './views/YamlEditorView.vue'
import MonitoringView from './views/MonitoringView.vue'
import ProbesView from './views/ProbesView.vue'
import SecurityView from './views/SecurityView.vue'
import CertificatesView from './views/CertificatesView.vue'
import AuditLogsView from './views/AuditLogsView.vue'
import SettingsView from './views/SettingsView.vue'

export const router = createRouter({
  history: createWebHashHistory(),
  routes: [
    { path: '/login', name: 'login', component: LoginView },
    { path: '/', name: 'dashboard', component: DashboardView },
    { path: '/nodes', name: 'nodes', component: NodesView },
    { path: '/inbounds', name: 'inbounds', component: InboundsView },
    { path: '/outbounds', name: 'outbounds', component: OutboundsView },
    { path: '/routing', name: 'routing', component: RoutingView },
    { path: '/relays', name: 'relays', component: RelaysView },
    { path: '/users', name: 'users', component: UsersView },
    { path: '/subscriptions', name: 'subscriptions', component: SubscriptionsView },
    { path: '/yaml-editor', name: 'yaml-editor', component: YamlEditorView },
    { path: '/monitoring', name: 'monitoring', component: MonitoringView },
    { path: '/probes', name: 'probes', component: ProbesView },
    { path: '/security', name: 'security', component: SecurityView },
    { path: '/certificates', name: 'certificates', component: CertificatesView },
    { path: '/audit-logs', name: 'audit-logs', component: AuditLogsView },
    { path: '/settings', name: 'settings', component: SettingsView },
  ],
})

router.beforeEach(async (to) => {
  if (!state.authChecked) {
    await checkSession()
  }
  if (!state.user && to.path !== '/login') {
    return '/login'
  }
  if (state.user && to.path === '/login') {
    return '/'
  }
  return true
})
