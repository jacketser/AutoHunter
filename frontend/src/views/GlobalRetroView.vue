<script setup>
import { computed, onActivated, onMounted, ref, watch } from "vue";
import { api } from "../api.js";

defineOptions({ name: "GlobalRetroView" });

const days = ref(7);
const data = ref(null);
const loading = ref(false);
const saving = ref(false);
const showAll = ref(false);

async function load(reset = true) {
  loading.value = true;
  try {
    data.value = await api.globalRetro(days.value);
    if (reset) showAll.value = false;
  } catch {
    data.value = null;
  } finally {
    loading.value = false;
  }
}

async function persist() {
  if (saving.value) return;
  saving.value = true;
  try {
    const res = await api.globalRetroPersist(days.value);
    data.value = res;
    const n = (res?.persisted || []).length;
    toast(n ? `已沉淀 ${n} 条全局负面模式` : "没有跨任务重复的模式，未新增沉淀");
  } catch (e) {
    toast("沉淀失败：" + (e?.message || e));
  } finally {
    saving.value = false;
  }
}

function toast(msg, ms = 2800) {
  const el = document.createElement("div");
  el.className = "toast";
  el.textContent = msg;
  document.body.appendChild(el);
  setTimeout(() => el.remove(), ms);
}

const crossTask = computed(() => (data.value?.cross_task || []));
const others = computed(() =>
  (data.value?.patterns || []).filter((p) => (p.task_count || 0) < 2)
);
const visible = computed(() => (showAll.value ? (data.value?.patterns || []) : crossTask.value));

const catLabel = { llm: "环境/模型", network: "网络", waf: "拦截", deepen: "深挖", budget: "轮数", no_vuln: "无果", other: "其他" };

watch(days, () => load());
onMounted(() => load());
onActivated(() => { if (data.value) load(); });
</script>

<template>
  <section class="view retro-global-view">
    <header class="page-head split">
      <div>
        <h2>全局复盘 <span class="intel-chip">RETRO</span></h2>
        <p class="page-sub">
          跨任务聚合失败模式：只有「多个任务都撞上」的死因才配当全局经验，会注入所有目标的提示词。
        </p>
      </div>
      <div class="head-actions">
        <select v-model.number="days">
          <option :value="7">近 7 天</option>
          <option :value="14">近 14 天</option>
          <option :value="30">近 30 天</option>
        </select>
        <button type="button" @click="load()" :disabled="loading">{{ loading ? "聚合中…" : "刷新" }}</button>
        <button type="button" class="primary" @click="persist" :disabled="saving">
          {{ saving ? "沉淀中…" : "沉淀为全局负面模式" }}
        </button>
      </div>
    </header>

    <div v-if="loading && !data" class="empty">正在跨任务聚合…</div>
    <template v-else-if="data">
      <div class="retro-cards">
        <div><span>参与任务</span><b>{{ data.tasks }}</b></div>
        <div><span>失败目标</span><b>{{ data.targets }}</b></div>
        <div><span>模式总数</span><b>{{ (data.patterns || []).length }}</b></div>
        <div><span>跨任务模式</span><b>{{ crossTask.length }}</b></div>
        <div><span>时间窗</span><b>{{ data.days }} 天</b></div>
      </div>

      <div v-if="!visible.length" class="empty">
        时间窗内没有跨任务重复的失败模式
        <span class="hint">说明最近各路目标死得比较分散，或任务太少；可以切更长的时间窗</span>
      </div>
      <div v-else class="retro-block">
        <h4>
          {{ showAll ? "全部模式" : "跨任务模式（≥2 个任务重复）" }}
          <button v-if="others.length" type="button" class="mini-action" @click="showAll = !showAll">
            {{ showAll ? "只看跨任务" : `显示全部 ${(data.patterns || []).length} 条` }}
          </button>
        </h4>
        <div v-for="p in visible" :key="p.pattern" class="gretro-row">
          <span class="retro-cat" :class="p.category">{{ catLabel[p.category] || p.category }}</span>
          <b class="gretro-task">{{ p.task_count }} 任务</b>
          <b class="gretro-count">{{ p.count }}×</b>
          <span class="retro-pattern">{{ p.pattern }}</span>
          <small>{{ (p.task_names || []).join("、") }}{{ (p.task_names || []).length >= 3 ? "…" : "" }}</small>
        </div>
      </div>
    </template>
    <div v-else class="empty">暂无数据</div>
  </section>
</template>

<style scoped>
.head-actions { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
.retro-cards { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 8px; margin-bottom: 14px; }
.retro-cards > div {
  background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius-sm);
  padding: 10px 12px; display: flex; flex-direction: column; gap: 2px;
}
.retro-cards span { font-size: var(--fs-xs); color: var(--faint); }
.retro-cards b { font-size: 1.2rem; }
.retro-block {
  background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius-sm);
  padding: 12px 14px;
}
.retro-block h4 {
  margin: 0 0 10px; font-size: var(--fs-sm); color: var(--muted); font-weight: 600;
  display: flex; align-items: center; gap: 10px;
}
.gretro-row {
  display: flex; align-items: baseline; gap: 10px; flex-wrap: wrap;
  font-size: var(--fs-sm); padding: 7px 0; border-top: 1px dashed var(--border-soft);
}
.gretro-row:first-of-type { border-top: 0; }
.gretro-task {
  font-size: var(--fs-xs); color: var(--accent-ink);
  background: var(--accent-bg); padding: 1px 6px; border-radius: var(--radius-sm);
}
.gretro-count { font-family: var(--mono, ui-monospace, monospace); font-size: var(--fs-sm); }
.retro-cat {
  font-size: var(--fs-xs); padding: 1px 6px; border-radius: var(--radius-sm);
  background: var(--nav); color: var(--muted);
}
.retro-cat.llm { color: var(--danger); background: var(--danger-bg); }
.retro-cat.network { color: var(--warn); background: var(--warn-bg); }
.retro-cat.waf { color: var(--info); background: var(--info-bg); }
.retro-cat.deepen { color: var(--ok); background: var(--ok-bg); }
.retro-pattern { font-family: var(--mono, ui-monospace, monospace); word-break: break-all; }
.gretro-row small { color: var(--faint); }
@media (max-width: 720px) {
  .retro-cards { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
</style>
