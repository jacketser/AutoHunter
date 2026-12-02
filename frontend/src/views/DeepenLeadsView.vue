<script setup>
import { computed, onActivated, onMounted, ref, watch } from "vue";
import { api } from "../api.js";
import { fmtLocalTime } from "../format.js";

defineOptions({ name: "DeepenLeadsView" });

const stats = ref({ events: 0, leads: 0, tasks: 0, latest_ts: "" });
const rows = ref([]);
const initialLoading = ref(true);
const refreshing = ref(false);
const tasks = ref([]);
const searchDraft = ref("");
const searchText = ref("");
const taskFilter = ref("");
const total = ref(0);
const page = ref(0);
const pageSize = 50;
const hasMore = ref(false);
const expanded = ref(new Set());
let searchTimer = null;

const fmtTime = fmtLocalTime;

const taskOptions = computed(() => tasks.value);

async function loadStats() {
  try { stats.value = await api.deepenLeadStats(); } catch { /* keep */ }
}

async function loadTasks() {
  try {
    const list = await api.tasks();
    tasks.value = (Array.isArray(list) ? list : []).map((t) => ({
      id: t.id, name: t.name || t.id, status: t.status || "",
    }));
  } catch { /* keep */ }
}

async function loadList() {
  if (!rows.value.length) initialLoading.value = true;
  else refreshing.value = true;
  try {
    const res = await api.deepenLeads({
      task_id: taskFilter.value || undefined,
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

function toggle(row) {
  const next = new Set(expanded.value);
  if (next.has(row.id)) next.delete(row.id); else next.add(row.id);
  expanded.value = next;
}

const allExpanded = computed(() => rows.value.length > 0 && rows.value.every((r) => expanded.value.has(r.id)));

function toggleAll() {
  expanded.value = allExpanded.value ? new Set() : new Set(rows.value.map((r) => r.id));
}

function statusLabel(s) {
  return { queued: "排队中", running: "进行中", done: "已挖到洞", dead: "已收敛", idle: "未开始", paused: "已暂停", stopped: "已停止" }[s] || s || "未知";
}

function statusTone(s) {
  if (s === "dead") return "muted";
  if (s === "queued") return "info";
  if (s === "running") return "warn";
  if (s === "done") return "ok";
  return "";
}

const requeueing = ref(new Set());

async function requeue(row) {
  if (requeueing.value.has(row.id)) return;
  if (!row.lead) {
    alert("这条历史线索没有存下完整指令，请先手动补一条深挖指令。");
    return;
  }
  if (!confirm(`确认把 ${row.host} 打回深挖？\n\n指令：${row.lead.slice(0, 200)}`)) return;
  const next = new Set(requeueing.value);
  next.add(row.id);
  requeueing.value = next;
  try {
    const res = await api.requeueDeepenLead(row.id);
    toast(`已打回深挖：${res.host}（第 ${res.deepen_count} 轮）`);
    await reload();
  } catch (e) {
    alert(`打回失败：${e?.message || e}`);
  } finally {
    const rest = new Set(requeueing.value);
    rest.delete(row.id);
    requeueing.value = rest;
  }
}

async function copyLead(row) {
  const text = row.lead || "";
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
  } catch { /* ignore */ }
}

watch([taskFilter], reload);
watch(searchDraft, (v) => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => {
    searchText.value = v.trim();
    page.value = 0;
    loadList();
  }, 180);
});

onMounted(async () => {
  await Promise.all([loadStats(), loadTasks(), loadList()]);
});
onActivated(() => {
  if (rows.value.length) reload();
});
</script>

<template>
  <section class="view deepen-leads-view" :class="{ 'is-refreshing': refreshing }">
    <div v-if="refreshing && !initialLoading" class="view-progress" aria-hidden="true"><i></i></div>

    <header class="page-head split">
      <div>
        <h2>未打穿线索 <span class="intel-chip">DEEPEN</span></h2>
        <p class="page-sub">
          入口已突破但没打穿的站点，worker 给出的定向深挖指令与发生时间——看上轮到底想从哪打进去。
        </p>
      </div>
      <router-link class="head-action" to="/">返回任务</router-link>
    </header>

    <div class="intel-dash">
      <div class="dash-card hero">
        <span class="dash-k">线索事件</span>
        <b class="dash-v">{{ stats.events }}</b>
        <span class="dash-sub">每次自动定向深挖一条</span>
      </div>
      <div class="dash-card info">
        <span class="dash-icon">◎</span>
        <b class="dash-v">{{ stats.leads }}</b>
        <span class="dash-k">涉及站点</span>
      </div>
      <div class="dash-card">
        <span class="dash-icon">▤</span>
        <b class="dash-v">{{ stats.tasks }}</b>
        <span class="dash-k">涉及任务</span>
      </div>
      <div class="dash-card">
        <span class="dash-icon">⏱</span>
        <b class="dash-v dv-time">{{ stats.latest_ts ? fmtTime(stats.latest_ts) : "—" }}</b>
        <span class="dash-k">最近一次</span>
      </div>
    </div>

    <div class="intel-toolbar">
      <div class="search-box">
        <span>⌕</span>
        <input v-model="searchDraft" placeholder="搜索 站点 / 任务 / 深挖指令内容" />
      </div>
      <select v-model="taskFilter">
        <option value="">全部任务</option>
        <option v-for="t in taskOptions" :key="t.id" :value="t.id">{{ t.name }}</option>
      </select>
      <button class="btn-ghost" @click="toggleAll" :disabled="!rows.length">
        {{ allExpanded ? "全部收起" : "全部展开" }}
      </button>
      <button class="btn-ghost" @click="reload" :disabled="refreshing">
        {{ refreshing ? "刷新中…" : "刷新" }}
      </button>
    </div>

    <div v-if="initialLoading" class="intel-grid">
      <div v-for="n in 6" :key="n" class="intel-row skeleton-hard"></div>
    </div>
    <div v-else-if="!rows.length" class="empty">
      暂无未打穿线索
      <span class="hint">当前筛选条件下没有「突破入口未打穿」的自动深挖记录</span>
    </div>
    <div v-else class="intel-grid">
      <article v-for="row in rows" :key="row.id" class="intel-row info dl-row">
        <span class="ir-kind info">
          <i>◎</i>深挖 #{{ row.deepen_count || "?" }}
        </span>
        <div class="ir-main">
          <b class="ir-primary">{{ row.host || "(未知站点)" }}</b>
          <button type="button" class="dl-lead-toggle" @click="toggle(row)">
            {{ expanded.has(row.id) ? "收起指令" : "查看深挖指令" }}
            <span v-if="!row.lead" class="muted">（历史事件未存全文）</span>
          </button>
          <p v-if="expanded.has(row.id)" class="dl-lead">{{ row.lead || "该事件写入时还未保存完整线索，只能从日志文本看到前 120 字。" }}</p>
          <p v-if="expanded.has(row.id) && row.lead && !row.lead_full" class="dl-note">
            历史事件只存了开头 120 字；本次升级之后产生的线索会保存完整指令。
          </p>
          <span class="ir-key">
            任务：{{ row.task_name || row.task_id || "-" }}
            <template v-if="row.dead_reason"> · 收敛原因：{{ row.dead_reason }}</template>
          </span>
          <div class="dl-actions">
            <router-link :to="`/task/${row.task_id}`" class="dl-link">打开看板</router-link>
            <button v-if="row.lead" type="button" class="dl-link" @click="copyLead(row)">复制指令</button>
            <button type="button" class="dl-link go" :disabled="requeueing.has(row.id)" @click="requeue(row)">
              {{ requeueing.has(row.id) ? "打回中…" : "打回深挖" }}
            </button>
          </div>
        </div>
        <div class="ir-side">
          <span class="ir-conf" :class="statusTone(row.target_status)">
            {{ statusLabel(row.target_status) }}
          </span>
          <small class="ir-src" v-if="row.target_deepen_count > (row.deepen_count || 0)">
            已深挖 {{ row.target_deepen_count }} 轮
          </small>
          <time>{{ fmtTime(row.ts) }}</time>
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
.dv-time { font-size: var(--fs-base); font-family: var(--mono, ui-monospace, monospace); }
.dl-row { grid-template-columns: 104px 1fr auto; align-items: start; }
.dl-lead-toggle {
  width: max-content; border: 1px solid var(--border-soft); background: var(--surface-2);
  color: var(--muted); border-radius: var(--radius-sm); font-size: var(--fs-xs);
  padding: 3px 9px; cursor: pointer;
}
.dl-lead-toggle:hover { color: var(--ink); border-color: var(--faint); }
.dl-lead {
  margin: 4px 0 2px; padding: 10px 12px;
  background: var(--surface-2); border: 1px solid var(--border-soft);
  border-left: 2px solid var(--info); border-radius: var(--radius-sm);
  font-size: var(--fs-sm); line-height: 1.6; white-space: pre-wrap; word-break: break-word;
}
.dl-note { margin: 2px 0 0; font-size: var(--fs-xs); color: var(--faint); }
.dl-actions { display: flex; gap: 12px; margin-top: 2px; }
.dl-link {
  border: 0; background: transparent; padding: 0; cursor: pointer;
  font-size: var(--fs-xs); color: var(--accent-ink); text-decoration: none;
}
.dl-link:hover { text-decoration: underline; }
.dl-link.go { font-weight: 600; }
.dl-link:disabled { opacity: .5; cursor: not-allowed; text-decoration: none; }
@media (max-width: 720px) {
  .dl-row { grid-template-columns: 1fr; gap: 8px; }
  .ir-side { align-items: flex-start; text-align: left; flex-direction: row; gap: 10px; flex-wrap: wrap; }
}
</style>
