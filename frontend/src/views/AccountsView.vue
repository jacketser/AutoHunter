<script setup>
import { computed, onActivated, onMounted, ref, watch } from "vue";
import { api } from "../api.js";
import { fmtLocalTime } from "../format.js";

defineOptions({ name: "AccountsView" });

const rows = ref([]);
const stats = ref({ total: 0, by_status: {}, hosts: 0, credential_visible: false });
const initialLoading = ref(true);
const refreshing = ref(false);
const status = ref("all");
const searchDraft = ref("");
const searchText = ref("");
const total = ref(0);
const page = ref(0);
const pageSize = 100;
const hasMore = ref(false);
const revealed = ref(new Set());
let searchTimer = null;

const fmtTime = fmtLocalTime;
const canSeeSecrets = computed(() => !!stats.value.credential_visible);

const privilegeTabs = [
  { key: "all", label: "全部权限" },
  { key: "user", label: "普通用户" },
  { key: "admin", label: "管理员" },
  { key: "superadmin", label: "超级管理员" },
  { key: "unknown", label: "未知" },
];

const privilege = ref("all");

function privilegeLabel(p) {
  return { user: "普通用户", admin: "管理员", superadmin: "超级管理员" }[p] || "未知";
}

function privilegeTone(p) {
  return { user: "likely", admin: "warn", superadmin: "danger" }[p] || "";
}

const statusTabs = [
  { key: "all", label: "全部" },
  { key: "active", label: "在用" },
  { key: "deleted", label: "已注销" },
  { key: "abandoned", label: "残留" },
];

function statusLabel(s) {
  return { active: "在用", deleted: "已注销", abandoned: "残留" }[s] || s || "-";
}

function statusTone(s) {
  return { active: "info", deleted: "ok", abandoned: "warn" }[s] || "";
}

async function loadStats() {
  try { stats.value = await api.accountStats(); } catch { /* keep */ }
}

async function loadList() {
  if (!rows.value.length) initialLoading.value = true;
  else refreshing.value = true;
  try {
    const res = await api.accounts({
      status: status.value,
      privilege: privilege.value,
      q: searchText.value || undefined,
      limit: pageSize,
      offset: page.value * pageSize,
    });
    rows.value = res?.items || [];
    total.value = res?.total || 0;
    hasMore.value = !!res?.has_more;
  } finally {
    initialLoading.value = false;
    refreshing.value = false;
  }
}

async function reload() {
  page.value = 0;
  await Promise.all([loadStats(), loadList()]);
}

function nextPage() {
  if (!hasMore.value || refreshing.value) return;
  page.value += 1;
  loadList();
}

function prevPage() {
  if (page.value <= 0 || refreshing.value) return;
  page.value -= 1;
  loadList();
}

function toggleReveal(id) {
  const next = new Set(revealed.value);
  if (next.has(id)) next.delete(id); else next.add(id);
  revealed.value = next;
}

async function markStatus(row, nextStatus) {
  const labels = { deleted: "已注销", abandoned: "残留", active: "在用" };
  if (!confirm(`把 ${row.host} 的账号 ${row.account_name} 标记为「${labels[nextStatus]}」？`)) return;
  try {
    await api.updateAccount(row.id, { status: nextStatus });
    toast(`已标记：${labels[nextStatus]}`);
    await reload();
  } catch (e) {
    alert(`操作失败：${e?.message || e}`);
  }
}

async function exportMd() {
  try {
    const res = await api.exportAccounts({ fmt: "md" });
    const text = res?.markdown || "";
    await navigator.clipboard.writeText(text).catch(() => {});
    const blob = new Blob([text], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "测试账号.md";
    a.click();
    URL.revokeObjectURL(url);
    toast(`已导出 ${res?.count ?? 0} 条（同时复制到剪贴板）`);
  } catch (e) {
    alert(`导出失败：${e?.message || e}`);
  }
}

function toast(msg, ms = 2600) {
  const el = document.createElement("div");
  el.className = "toast";
  el.textContent = msg;
  document.body.appendChild(el);
  setTimeout(() => el.remove(), ms);
}

watch([status, privilege], reload);
watch(searchDraft, (v) => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => {
    searchText.value = v.trim();
    page.value = 0;
    loadList();
  }, 180);
});

onMounted(reload);
onActivated(() => { if (rows.value.length) reload(); });
</script>

<template>
  <section class="view accounts-view" :class="{ 'is-refreshing': refreshing }">
    <div v-if="refreshing && !initialLoading" class="view-progress" aria-hidden="true"><i></i></div>

    <header class="page-head split">
      <div>
        <h2>测试账号台账 <span class="intel-chip">SENTINEL</span></h2>
        <p class="page-sub">
          注册过的测试账号留痕：站点、账号、凭证、用途、是否已注销。报告复现时直接取用。
        </p>
      </div>
      <button class="head-action" type="button" @click="exportMd">导出 Markdown</button>
    </header>

    <div class="intel-dash">
      <div class="dash-card hero">
        <span class="dash-k">账号总数</span>
        <b class="dash-v">{{ stats.total }}</b>
        <span class="dash-sub">涉及 {{ stats.hosts }} 个站点</span>
      </div>
      <div class="dash-card info">
        <span class="dash-icon">◉</span>
        <b class="dash-v">{{ stats.by_privilege?.user || 0 }}</b>
        <span class="dash-k">普通用户账号</span>
      </div>
      <div class="dash-card warn">
        <span class="dash-icon">★</span>
        <b class="dash-v">{{ stats.by_privilege?.admin || 0 }}</b>
        <span class="dash-k">管理员账号</span>
      </div>
      <div class="dash-card danger">
        <span class="dash-icon">◆</span>
        <b class="dash-v">{{ (stats.by_privilege?.superadmin || 0) }}</b>
        <span class="dash-k">超管账号</span>
      </div>
    </div>

    <div class="intel-toolbar">
      <div class="kind-tabs">
        <button v-for="t in statusTabs" :key="t.key" type="button"
                class="kind-tab" :class="{ on: status === t.key }" @click="status = t.key">
          {{ t.label }}
        </button>
      </div>
      <select v-model="privilege" class="priv-select">
        <option v-for="t in privilegeTabs" :key="t.key" :value="t.key">{{ t.label }}</option>
      </select>
      <div class="search-box">
        <span>⌕</span>
        <input v-model="searchDraft" placeholder="搜索 站点 / 账号 / 邮箱 / 用途" />
      </div>
      <button class="btn-ghost" @click="reload" :disabled="refreshing">
        {{ refreshing ? "刷新中…" : "刷新" }}
      </button>
    </div>

    <p v-if="!canSeeSecrets" class="create-mini">
      当前令牌不是 full 权限，凭证只显示「已登记」，不展示明文。
    </p>

    <div v-if="initialLoading" class="intel-grid">
      <div v-for="n in 6" :key="n" class="intel-row skeleton-hard"></div>
    </div>
    <div v-else-if="!rows.length" class="empty">
      还没有注册记录
      <span class="hint">worker 调用 register_account 注册测试账号后会自动登记到这里</span>
    </div>
    <div v-else class="intel-grid">
      <article v-for="row in rows" :key="row.id" class="intel-row ac-row" :class="row.status">
        <span class="ir-kind" :class="statusTone(row.status)">
          <i>{{ row.status === 'active' ? '◉' : row.status === 'deleted' ? '✓' : '⚠' }}</i>
          {{ statusLabel(row.status) }}
        </span>
        <div class="ir-main">
          <b class="ir-primary">
            {{ row.host || "-" }} · {{ row.account_name || "(未记账号名)" }}
            <span class="priv-badge" :class="privilegeTone(row.privilege)">{{ privilegeLabel(row.privilege) }}</span>
          </b>
          <span class="ir-key">
            注册 {{ fmtTime(row.created_at) }}
            <template v-if="row.contact"> · 邮箱/手机来源：{{ row.contact }}</template>
            <template v-if="row.identity_slot"> · 身份 {{ row.identity_slot }}</template>
          </span>
          <span v-if="row.usage" class="ir-key">用途：{{ row.usage }}</span>
          <div v-if="row.has_credential" class="ac-cred">
            <button type="button" class="dl-link" @click="toggleReveal(row.id)">
              {{ revealed.has(row.id) ? "隐藏凭证" : "查看凭证" }}
            </button>
            <span v-if="revealed.has(row.id) && canSeeSecrets" class="ac-cred-text">
              <template v-if="row.password">密码 {{ row.password }}</template>
              <template v-if="row.token"> token {{ row.token }}</template>
              <template v-if="row.cookie"> cookie {{ row.cookie }}</template>
            </span>
            <span v-else-if="revealed.has(row.id)" class="ac-cred-text muted">需要 full 令牌才能看明文</span>
          </div>
          <span v-else class="ir-key muted">无凭证记录</span>
          <div class="dl-actions">
            <router-link v-if="row.task_id" :to="`/task/${row.task_id}`" class="dl-link">打开任务</router-link>
            <button v-if="row.status !== 'deleted'" type="button" class="dl-link" @click="markStatus(row, 'deleted')">标记已注销</button>
            <button v-if="row.status === 'active'" type="button" class="dl-link" @click="markStatus(row, 'abandoned')">标记残留</button>
            <button v-if="row.status !== 'active'" type="button" class="dl-link" @click="markStatus(row, 'active')">恢复在用</button>
          </div>
        </div>
        <div class="ir-side">
          <span class="ir-conf" :class="statusTone(row.status)">{{ statusLabel(row.status) }}</span>
          <small class="ir-src">{{ row.task_name || row.task_id || "-" }}</small>
        </div>
      </article>
    </div>

    <div v-if="!initialLoading && total > pageSize" class="hard-pager">
      <button type="button" @click="prevPage" :disabled="page <= 0 || refreshing">上一页</button>
      <span>第 {{ page + 1 }} 页 · {{ page * pageSize + 1 }}-{{ page * pageSize + rows.length }} / {{ total }}</span>
      <button type="button" @click="nextPage" :disabled="!hasMore || refreshing">下一页</button>
    </div>
  </section>
</template>

<style scoped>
.priv-select { min-width: 120px; }
.priv-badge {
  display: inline-block; margin-left: 8px; padding: 1px 7px;
  border-radius: var(--radius-sm); font-size: var(--fs-xs); font-weight: 600;
  background: var(--nav); color: var(--muted);
}
.priv-badge.likely { color: var(--muted); background: var(--nav); }
.priv-badge.warn { color: var(--warn); background: var(--warn-bg); }
.priv-badge.danger { color: var(--danger); background: var(--danger-bg); }
.ac-row { grid-template-columns: 92px 1fr auto; align-items: start; }
.ac-cred { display: flex; flex-direction: column; align-items: flex-start; gap: 4px; margin-top: 2px; }
.ac-cred-text {
  font-family: var(--mono, ui-monospace, monospace);
  font-size: var(--fs-xs); color: var(--ink);
  background: var(--surface-2); border: 1px solid var(--border-soft);
  border-radius: var(--radius-sm); padding: 6px 8px; word-break: break-all;
}
@media (max-width: 720px) {
  .ac-row { grid-template-columns: 1fr; gap: 8px; }
  .ir-side { align-items: flex-start; text-align: left; flex-direction: row; gap: 10px; }
}
</style>
