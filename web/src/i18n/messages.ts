import { ref } from 'vue'

export type Lang = 'en' | 'zh' | 'ru'

export const currentLang = ref<Lang>((localStorage.getItem('r4_lang') as Lang) || 'en')

export function setLang(l: Lang) {
  currentLang.value = l
  localStorage.setItem('r4_lang', l)
}

const dict: Record<string, [string, string, string]> = {
  // [en, zh, ru]
  dashboard: ['Dashboard', '仪表盘', 'Обзор'],
  nodes: ['Nodes', '节点管理', 'Узлы'],
  inbounds: ['Inbounds', '入站管理', 'Входящие'],
  outbounds: ['Outbounds', '出站管理', 'Исходящие'],
  routing: ['Routing', '路由规则', 'Маршрутизация'],
  relays: ['Relays', '中转线路', 'Ретрансляторы'],
  users: ['Users', '用户管理', 'Пользователи'],
  subscriptions: ['Subscriptions', '订阅管理', 'Подписки'],
  yamlEditor: ['YAML Editor', 'YAML 编辑器', 'YAML Редактор'],
  monitoring: ['Monitoring', '资源监控', 'Мониторинг'],
  probes: ['Probes', '线路探针', 'Проверки'],
  security: ['Security', '安全中心', 'Безопасность'],
  certificates: ['Certificates', '证书管理', 'Сертификаты'],
  auditLogs: ['Audit Logs', '操作审计', 'Журнал аудита'],
  settings: ['Settings', '系统设置', 'Настройки'],
  healthy: ['Healthy', '运行正常', 'Исправен'],
  degraded: ['Degraded', '存在异常', 'Сбой'],
  logout: ['Sign out', '退出登录', 'Выйти'],
  login: ['Sign in', '登录', 'Войти'],
  username: ['Username', '用户名', 'Имя пользователя'],
  password: ['Password', '密码', 'Пароль'],
  totp: ['2FA Code (if enabled)', '双因素验证码（如已开启）', 'Код 2FA (если включён)'],
  overview: ['Overview', '全局概览', 'Сводка'],
  online: ['Online', '在线节点', 'В сети'],
  routes: ['Routes', '活跃线路', 'Маршруты'],
  alerts: ['Recent alerts', '最近告警', 'Последние оповещения'],
  trafficHistory: ['Latency & Health History', '延迟与健康趋势', 'История задержек'],
  addNode: ['Add remote node', '添加远程节点', 'Добавить узел'],
  pastePairing: ['Paste Agent registration info', '粘贴从节点配对信息', 'Вставьте данные регистрации'],
  testConnection: ['Test connection', '测试连接', 'Проверить'],
  save: ['Save', '保存', 'Сохранить'],
  cancel: ['Cancel', '取消', 'Отмена'],
  delete: ['Delete', '删除', 'Удалить'],
  refresh: ['Refresh', '刷新', 'Обновить'],
  role: ['Role', '角色', 'Роль'],
  status: ['Status', '状态', 'Статус'],
  latency: ['Latency', '延迟', 'Задержка'],
  actions: ['Actions', '操作', 'Действия'],
  check: ['Check', '检查', 'Проверить'],
  savePublish: ['Save & Publish', '保存并发布', 'Сохранить и опубликовать'],
  history: ['History', '历史版本', 'История'],
  restore: ['Restore', '恢复', 'Восстановить'],
  maskSecrets: ['Mask secrets', '遮挡敏感信息', 'Скрыть секреты'],
  diff: ['Diff', '差异对比', 'Сравнение'],
  newTemplate: ['New Template', '新建模板', 'Новый шаблон'],
  copyPreview: ['Copy Preview', '复制预览', 'Копировать'],
  copied: ['Copied', '已复制', 'Скопировано'],
  probeDisclaimer: [
    'Server-side probes measure relay-to-landing and host egress quality. They cannot independently detect issues between your client/campus network and the entry server.',
    '服务器探针仅监测入口至落地及服务器出口质量，无法单独判断客户端或校园网到入口节点之间的网络故障。',
    'Серверные проверки измеряют канал от шлюза до выхода и не определяют проблемы между вашим устройством и входным узлом.',
  ],
  rejectInvariant: [
    'Fail-closed policy active: unmatched relay users and exhausted failovers always route to REJECT, never direct egress.',
    '默认拒绝策略生效：未匹配的中转用户及全部备用失效的线路将路由至 REJECT，绝不会从入口节点直出。',
    'Активна политика fail-closed: несопоставленные пользователи и сбои направляются в REJECT, а не напрямую.',
  ],
}

export function t(key: string): string {
  const row = dict[key]
  if (!row) return key
  if (currentLang.value === 'zh') return row[1]
  if (currentLang.value === 'ru') return row[2]
  return row[0]
}
