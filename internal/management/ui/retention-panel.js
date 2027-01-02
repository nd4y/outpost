const messages = {
  survivalHeading: ["Copies after excluding this node", "Копии без выбранной ноды"],
  survivalHelp: [
    "Choose the generations and other trusted holders to check. Only complete, pinned copies with a recent ciphertext check count. This check grants no permission to delete or release a copy.",
    "Выберите поколения и другие доверенные ноды. Учитываются полные закреплённые копии со свежей проверкой шифротекста. Проверка не разрешает удалять копии или снимать закрепление.",
  ],
  survivalHolders: ["Other trusted holders (up to 7)", "Другие доверенные ноды (до 7)"],
  survivalGenerations: ["Generations on this node (up to 64)", "Поколения на этой ноде (до 64)"],
  survivalSubmit: ["Check remaining copies", "Проверить оставшиеся копии"],
  survivalExcluded: ["Excluded node", "Исключённая нода"],
  survivalMinimum: ["Minimum in the signed policy", "Минимум по подписанной политике"],
  survivalNoPolicy: [
    "No minimum for removing generations is set in this policy. The check is unavailable.",
    "В политике не задан минимум для вывода поколений. Проверка недоступна.",
  ],
  survivalNoHistory: [
    "No complete local generations were reported for this node.",
    "В отчёте этой ноды нет полных локальных поколений.",
  ],
  survivalNoHolders: [
    "The policy lists no other trusted holders for this domain.",
    "В политике домена нет других доверенных нод для хранения копий.",
  ],
  survivalStale: [
    "Refresh the policy and the selected node’s inventory before checking the other copies.",
    "Перед проверкой других копий обновите политику и опись выбранной ноды.",
  ],
  survivalSelect: [
    "Choose 1 to 7 other holders and 1 to 64 generations.",
    "Выберите от 1 до 7 других нод и от 1 до 64 поколений.",
  ],
  survivalStaging: [
    "Checking the selected holders and the current policy…",
    "Идёт проверка выбранных нод и действующей политики…",
  ],
  survivalRead: [
    "Check complete. The result describes the observation time only.",
    "Проверка завершена. Результат относится к моменту наблюдения.",
  ],
  survivalMissing: [
    "The registry cannot confirm a current observation. Refresh and retry.",
    "Реестр не смог подтвердить актуальность наблюдения. Обновите данные и повторите проверку.",
  ],
  survivalChanged: [
    "The policy or evidence changed. Refresh before checking again.",
    "Политика или подтверждения изменились. Обновите данные перед повторной проверкой.",
  ],
  survivalFailed: [
    "The result does not match the selected generations or policy. Refresh and retry.",
    "Ответ не соответствует выбранным поколениям или политике. Обновите данные и повторите проверку.",
  ],
  survivalDenied: ["Access to this check was denied.", "Нет прав на эту проверку."],
  survivalOffline: [
    "The service is unreachable. The remaining copies are unknown.",
    "Сервис недоступен. Число оставшихся копий неизвестно.",
  ],
  survivalTime: ["Checked at", "Время проверки"],
  survivalRevision: ["Registry revision", "Ревизия реестра"],
  survivalReport: ["Signed report digest", "Хеш подписанного отчёта"],
  survivalReportTime: ["Reported at", "Время отчёта"],
  survivalReportSequence: ["Report sequence", "Номер отчёта"],
  survivalConfig: ["Holder policy revision", "Ревизия политики ноды"],
  survivalVerified: ["Ciphertext checked at", "Время проверки шифротекста"],
  survivalHolder: ["Trusted holder", "Доверенная нода"],
  survivalCount: ["Holders with evidence", "Нод с подтверждениями"],
  survivalInfo: ["Show holder reports", "Показать отчёты нод"],
  survivalNoEvidence: [
    "No qualifying report. The copy may still exist.",
    "Подходящих отчётов нет. Копия может существовать.",
  ],
  OBSERVED_MINIMUM_MET: ["Minimum observed", "Минимум подтверждён"],
  INSUFFICIENT_EVIDENCE: ["Insufficient evidence", "Недостаточно подтверждений"],
  CONFLICTING_EVIDENCE: [
    "Conflicting reports. Do not rely on the count.",
    "Отчёты противоречат друг другу. На число копий полагаться нельзя.",
  ],

  survivalGeneration: ["Generation", "Поколение"],
  selectionTitle: ["Prepare a step offline", "Подготовить шаг вне браузера"],
  selectionHint: [
    "Choose a command for the selected node. Save the private selection file in a protected folder. Combine it with a separately signed grant or permit using retention-step-build. This download sends no command.",
    "Выберите команду для текущего узла. Сохраните файл выбора в защищённом каталоге. С помощью retention-step-build объедините его с отдельно подписанным разрешением. При скачивании команда не отправляется.",
  ],
  selectionLabel: ["Action and reference", "Действие и основание"],
  selectionChoose: ["Choose an action", "Выберите действие"],
  selectionLimit: ["Command expiry in UTC", "Срок действия команды по UTC"],
  selectionSave: ["Download selection", "Скачать файл выбора"],
  selectionNone: [
    "No new step is available on this node. Check the plan and the authority of the selected node. For a held copy, select its holder.",
    "На этом узле нет доступных новых шагов. Проверьте план и полномочия выбранного узла. Для закреплённой копии выберите узел, где она хранится.",
  ],
  selectionDone: [
    "Selection prepared. Keep it with the original signed documents. Return here to review the resulting step.",
    "Файл выбора подготовлен. Храните его с исходными подписанными документами. Вернитесь сюда для проверки готового шага.",
  ],
  selectionInvalid: [
    "Check the selected node, plan, command expiry and authority. Reload before preparing the step again.",
    "Сверьте узел, план, срок команды и полномочия. Перед следующей попыткой обновите план.",
  ],
  priorClosure: [
    "A close request already exists. Check its receipt before preparing a replacement. For an uncertain result, reuse the original request.",
    "Запрос закрытия уже есть. Проверьте его квитанцию перед заменой. При неизвестном результате повторите исходный запрос.",
  ],
  selectionCheck: [
    "Rechecking the plan and current authority…",
    "Повторно проверяем план и полномочия…",
  ],

  heading: ["Retention plans", "Планы хранения"],
  intro: [
    "Check plans across the selected domain. Registration and staging receipts do not confirm deletion.",
    "Планы охватывают весь выбранный домен. Регистрация плана и сохранение шагов не подтверждают удаление.",
  ],
  choosePlan: ["Plan and retiring node", "План и узел вывода поколений"],
  choose: ["Choose a plan", "Выберите план"],
  load: ["Load plans", "Загрузить планы"],
  current: ["Current plan", "Текущее состояние плана"],
  stageTitle: ["Staging receipts", "Квитанции сохранения шагов"],
  stepTitle: ["Review a signed step", "Проверка подписанного шага"],
  help: [
    "Choose a signed step request up to 96 KiB. Sign outside this browser. The service verifies signatures and the worker checks execution conditions.",
    "Выберите подписанный запрос шага до 96 КиБ. Подписывать нужно вне браузера. Подписи проверяет сервис, условия исполнения проверяет воркер.",
  ],
  file: ["Signed request", "Подписанный запрос"],
  inspect: ["Review step", "Проверить шаг"],
  consent: [
    "I checked this plan, the affected generations and the exact signed action. Store this step for automatic execution.",
    "Я сверил план, затронутые поколения и подписанное действие. Сохранить этот шаг для автоматического исполнения.",
  ],
  submit: ["Store reviewed step", "Сохранить проверенный шаг"],
  cancel: ["Cancel review", "Отменить проверку"],
  loading: ["Reading the registry…", "Чтение реестра…"],
  empty: ["No plans registered for this domain.", "В этом домене нет зарегистрированных планов."],
  listed: [
    "Choose a plan to read its status and recorded steps.",
    "Выберите план для просмотра его состояния и сохранённых шагов.",
  ],
  ready: [
    "Plan and steps read at one registry revision.",
    "План и шаги прочитаны из одной ревизии реестра.",
  ],
  error: [
    "The plan could not be verified or the registry changed. Load plans again.",
    "Не удалось проверить план или реестр изменился. Загрузите планы снова.",
  ],
  noSteps: [
    "No steps recorded at this revision. A request may still be in flight.",
    "В этой ревизии шагов нет. Запрос ещё может быть в пути.",
  ],
  invalid: [
    "Cannot use this step. Check the signed request, plan, identity and time window.",
    "Этот шаг недоступен. Проверьте подписанный запрос, план, полномочия и сроки.",
  ],
  reading: ["Checking the selected file on this device…", "Проверка файла на этом устройстве…"],
  submitting: [
    "Checking authorization and current plan before sending…",
    "Проверка полномочий и текущего плана перед отправкой…",
  ],
  sending: [
    "Step sent. Checking for the storage receipt. You can no longer cancel this request.",
    "Шаг отправлен. Проверяем квитанцию о сохранении. Отменить отправленный запрос уже нельзя.",
  ],
  changed: [
    "The plan or authorization changed. Nothing was sent. Reload and review the step again.",
    "План или полномочия изменились. Запрос не отправлен. Обновите список и проверьте шаг заново.",
  ],
  uncertain: [
    "Storage is unconfirmed. Load the plan and match the original operation and digest before considering another submission.",
    "Сохранение не подтверждено. Загрузите план и сверьте исходную операцию и хеш перед решением о повторной отправке.",
  ],
  stored: [
    "The service has stored the exact step. Check execution separately. Reload for the latest plan.",
    "Сервис сохранил именно этот шаг. Исполнение проверяется отдельно. Обновите план для просмотра изменений.",
  ],
  existing: [
    "This request already has a matching staging receipt. No new request was sent.",
    "Для этого шага уже есть совпадающая квитанция сохранения. Повторный запрос не отправлен.",
  ],
  blocked: [
    "This action is unavailable in the current plan state. Refresh the plan and check the prerequisites.",
    "В текущем состоянии плана это действие недоступно. Обновите план и сверьте необходимые условия.",
  ],
  WAITING_FOR_HOLDS: [
    "Check missing generations and obtain signed holds on the surviving nodes.",
    "Сверьте поколения без подтверждений и получите подписанные закрепления на остающихся узлах.",
  ],
  READY_TO_SIGN: [
    "The draft is ready. Review survivor evidence before signing the retirement permit offline.",
    "Черновик готов. Проверьте доказательства сохранности оставшихся копий перед подписью разрешения на вывод поколений вне браузера.",
  ],
  WINDOW_EXPIRED: [
    "The retirement window closed. Obtain a closure receipt before releasing any holds.",
    "Окно вывода поколений истекло. Получите подтверждение закрытия перед снятием закреплений.",
  ],
  POLICY_BLOCKED: [
    "Check policy, authority and available reports. Retirement is blocked.",
    "Проверьте политику, полномочия и доступность отчётов. Вывод поколений заблокирован.",
  ],
  COMMAND_CONFLICT: [
    "Check the original operation and binding. Do not retry with different bytes.",
    "Проверьте исходную операцию и её привязку. Не повторяйте её с другими данными.",
  ],
  RETIREMENT_INTENT_RECORDED: [
    "The intent is recorded. Check command delivery and the worker receipt.",
    "Намерение записано. Проверьте доставку команды и квитанцию воркера.",
  ],
  RETIREMENT_QUEUED: [
    "The command is queued. Wait for the worker receipt.",
    "Команда поставлена в очередь. Дождитесь квитанции воркера.",
  ],
  RETIREMENT_REPORTED_COMPLETE: [
    "The worker reported completion. Check closure before releasing any holds.",
    "Воркер сообщил о завершении. Проверьте закрытие перед снятием закреплений.",
  ],
  RETIREMENT_EFFECT_UNCONFIRMED: [
    "The effect is unknown. Reconcile the original operation and obtain closure evidence.",
    "Результат неизвестен. Сверьте исходную операцию и получите доказательство закрытия.",
  ],
  CLOSURE_PENDING: [
    "Await the signed closure receipt. Do not release holds yet.",
    "Дождитесь подписанной квитанции закрытия. Снимать закрепления пока нельзя.",
  ],
  CLOSED_AWAITING_RELEASES: [
    "Closure is confirmed. Check outstanding holds before submitting their signed releases.",
    "Закрытие подтверждено. Сверьте оставшиеся закрепления перед отправкой подписанных запросов на снятие.",
  ],
  SETTLED: [
    "The plan is closed and all known holds are released. Check the original retirement result separately.",
    "План закрыт, все известные закрепления сняты. Результат исходного вывода поколений проверяется отдельно.",
  ],
  operation: ["Operation", "Операция"],
  plan: ["Plan", "План"],
  actor: ["Actor", "Инициатор"],
  registry: ["Registry revision", "Ревизия реестра"],
  domain: ["Domain", "Домен"],
  tenant: ["Tenant", "Арендатор"],
  node: ["Destination node", "Узел назначения"],
  retiring: ["Retiring node", "Узел вывода поколений"],
  status: ["State", "Состояние"],
  next: ["Next check", "Следующая проверка"],
  generations: ["Affected generations", "Затронутые поколения"],
  minimum: ["Required survivor copies", "Требуется остающихся копий"],
  missing: ["Generations missing evidence", "Поколения без подтверждений"],
  holds: ["Hold commands", "Команды закрепления"],
  closure: ["Closure receipt digest", "Хеш квитанции закрытия"],
  closeNeeded: ["Closure required", "Нужно закрыть операцию"],
  yes: ["Yes", "Да"],
  no: ["No", "Нет"],
  expiry: ["Expires", "Срок действия"],
  start: ["Window opens", "Начало окна"],
  fileDigest: ["File SHA-256", "SHA-256 файла"],
  digest: ["Request digest", "Хеш запроса"],
  saved: ["Staged at", "Время сохранения"],
  seq: ["Staging revision", "Ревизия сохранения"],
  config: ["Expected configuration revision", "Ожидаемая ревизия конфигурации"],
  hold: ["Hold digest", "Хеш закрепления"],
  release: ["Release proof digest", "Хеш подтверждения снятия"],
  RETIRE: [
    "Retire generations. This permit can authorize deletion.",
    "Вывод поколений. Это разрешение может привести к удалению данных.",
  ],
  HOLD: ["Place a durable hold on a generation", "Закрепить поколение"],
  CLOSE: ["Close the retirement operation", "Закрыть операцию вывода поколений"],
  RELEASE: ["Release a hold on a generation", "Снять закрепление поколения"],
};
const id = (v) => typeof v === "string" && /^[a-f0-9]{64}$/.test(v);
const count = (v) => Number.isSafeInteger(v) && v >= 0;
const positive = (v) => count(v) && v !== 0;
const instant = (v) => positive(v) && v <= 2 ** 40;
const bounded = (v, max = 128) => Array.isArray(v) && v.length <= max;
const ids = (v) =>
  bounded(v, 64) && v.length !== 0 && v.every((item, i) => id(item) && (!i || v[i - 1] < item));
function check(ok) {
  if (!ok) throw new Error("INVALID");
}
function indexBody(data, scope, format) {
  check(
    data?.format === format &&
      data.authorization === "NONE" &&
      data.tenant === scope.tenant &&
      data.domain === scope.domain &&
      count(data.registryRevision),
  );
}
export function checkPlans(index, scope) {
  indexBody(index, scope, "outpost-retention-plan-index-1");
  check(bounded(index.plans));
  const known = new Set();
  let prior;
  for (const p of index.plans) {
    check(
      id(p?.operationId) &&
        !known.has(p.operationId) &&
        id(p.node) &&
        instant(p.registeredUnix) &&
        positive(p.registrationRevision) &&
        p.registrationRevision <= index.registryRevision,
    );
    if (prior)
      check(
        prior.registrationRevision > p.registrationRevision ||
          (prior.registrationRevision === p.registrationRevision &&
            prior.operationId < p.operationId),
      );
    known.add(p.operationId);
    prior = p;
  }
  return index;
}
export function checkSteps(data, scope, entry, minRevision) {
  indexBody(data, scope, "outpost-retention-step-index-1");
  check(
    data.planOperationId === entry.operationId &&
      data.registryRevision >= minRevision &&
      bounded(data.steps),
  );
  let previous = entry.registrationRevision;
  const seen = new Set();
  for (const row of data.steps) {
    const r = row?.receipt;
    check(
      id(row?.node) &&
        ["retention", "maintenance"].includes(row.kind) &&
        r?.format === "outpost-retention-step-1" &&
        r.planOperationId === entry.operationId &&
        id(r.operationId) &&
        id(r.actor) &&
        id(r.requestDigest) &&
        instant(r.stagedUnix) &&
        r.stagedUnix >= entry.registeredUnix &&
        positive(r.stagingRevision) &&
        r.stagingRevision > previous &&
        r.stagingRevision <= data.registryRevision &&
        !seen.has(r.operationId),
    );
    if (row.kind === "maintenance")
      check(row.node === entry.node && r.operationId === entry.operationId);
    else check(r.operationId !== entry.operationId);
    previous = r.stagingRevision;
    seen.add(r.operationId);
  }
  return data;
}
const phases = [
  "WAITING_FOR_HOLDS",
  "READY_TO_SIGN",
  "WINDOW_EXPIRED",
  "POLICY_BLOCKED",
  "COMMAND_CONFLICT",
  "RETIREMENT_INTENT_RECORDED",
  "RETIREMENT_QUEUED",
  "RETIREMENT_REPORTED_COMPLETE",
  "RETIREMENT_EFFECT_UNCONFIRMED",
  "CLOSURE_PENDING",
  "CLOSED_AWAITING_RELEASES",
  "SETTLED",
];
function proof(item, node) {
  return (
    id(item?.digest) &&
    id(item.commandOperationId) &&
    item.node === node &&
    instant(item.observedUnix) &&
    typeof item.proof === "string" &&
    item.proof.length > 0 &&
    item.proof.length <= 5464
  );
}
// A new report may advance the registry after the immutable registration
// entry was listed. The two mutable views must still agree and never regress.
export function checkPlan(status, steps, scope, entry, minRevision) {
  const revision = status?.registryRevision;
  check(
    status?.format === "outpost-retention-plan-status-1" &&
      status.authorization === "NONE" &&
      phases.includes(status.state) &&
      typeof status.closeRequired === "boolean" &&
      positive(revision) &&
      revision >= minRevision,
  );
  checkSteps(steps, scope, entry, revision);
  check(steps.registryRevision === revision);
  const plan = status.plan;
  const request = plan?.request,
    p = request?.preview;
  check(
    plan?.format === "outpost-retention-plan-1" &&
      plan.tenant === scope.tenant &&
      id(plan.actor) &&
      plan.registeredUnix === entry.registeredUnix &&
      plan.registrationRevision === entry.registrationRevision &&
      request?.format === "outpost-retention-plan-request-1" &&
      p?.format === "outpost-maintenance-permit-2" &&
      p.domain === scope.domain &&
      p.operation === entry.operationId &&
      p.window?.node === entry.node &&
      instant(p.window.startUnix) &&
      instant(p.window.expiresUnix) &&
      p.window.startUnix < p.window.expiresUnix &&
      p.window.expiresUnix - p.window.startUnix <= 86400 &&
      plan.registeredUnix < p.window.expiresUnix &&
      id(p.repository) &&
      positive(p.epoch) &&
      positive(p.revision) &&
      ids(p.retire) &&
      ids(request.holdCommands) &&
      !request.holdCommands.includes(p.operation),
  );
  const ready = status.state === "READY_TO_SIGN",
    missing = status.state === "WAITING_FOR_HOLDS";
  if (ready || missing) {
    const d = status.draft;
    check(
      !status.closeRequired &&
        d?.format === "outpost-retention-draft-1" &&
        d.registryRevision === revision &&
        d.authorization === "NONE" &&
        positive(d.minimumCopies) &&
        d.minimumCopies <= 8 &&
        instant(d.evaluatedUnix) &&
        positive(d.targetConfigurationRevision) &&
        bounded(d.missingGenerations, 64) &&
        bounded(d.sources, 512) &&
        d.missingGenerations.every(
          (x, i) => p.retire.includes(x) && (!i || d.missingGenerations[i - 1] < x),
        ),
    );
    if (missing)
      check(
        d.state === "INSUFFICIENT_EVIDENCE" &&
          d.missingGenerations.length > 0 &&
          d.permit === undefined,
      );
    if (ready)
      check(
        d.state === "READY_TO_SIGN" &&
          d.missingGenerations.length === 0 &&
          d.permit?.operation === p.operation &&
          d.permit.domain === p.domain &&
          d.permit.repository === p.repository &&
          d.permit.epoch === p.epoch &&
          d.permit.revision === p.revision &&
          d.permit.window?.node === entry.node &&
          JSON.stringify(d.permit.retire) === JSON.stringify(p.retire),
      );
  } else check(status.draft === undefined);
  const closed = status.state === "CLOSED_AWAITING_RELEASES" || status.state === "SETTLED";
  if (closed) {
    check(
      proof(status.closure, entry.node) && !status.closeRequired && bounded(status.holds ?? []),
    );
    const seen = new Set();
    for (const h of status.holds ?? []) {
      check(
        id(h.node) &&
          id(h.holdDigest) &&
          !seen.has(h.holdDigest) &&
          ["HELD", "HOLD_UNCONFIRMED", "RELEASED"].includes(h.state),
      );
      seen.add(h.holdDigest);
      if (h.state === "RELEASED") check(proof(h.release, h.node));
      else check(h.release === undefined);
    }
    check(
      (status.holds ?? []).every((h) => h.state === "RELEASED") === (status.state === "SETTLED"),
    );
  } else check(status.closure === undefined && status.holds === undefined);
  if (status.state.startsWith("RETIREMENT_"))
    check(status.retirement?.operationId === entry.operationId);
  if (
    status.state === "WINDOW_EXPIRED" ||
    status.state === "CLOSURE_PENDING" ||
    status.state === "RETIREMENT_EFFECT_UNCONFIRMED" ||
    status.state === "RETIREMENT_REPORTED_COMPLETE"
  )
    check(status.closeRequired);
  return { status, steps };
}
function allowed(status, step, matchesRetentionRelease) {
  switch (step.action) {
    case "HOLD":
      return (
        status.state === "WAITING_FOR_HOLDS" &&
        status.draft.missingGenerations.includes(step.generation)
      );
    case "RETIRE":
      return status.state === "READY_TO_SIGN";
    case "CLOSE":
      return (
        status.closeRequired ||
        [
          "WAITING_FOR_HOLDS",
          "READY_TO_SIGN",
          "RETIREMENT_INTENT_RECORDED",
          "RETIREMENT_QUEUED",
        ].includes(status.state)
      );
    case "RELEASE":
      return matchesRetentionRelease(status, step);
    default:
      return false;
  }
}

// Every selection must target the node whose policy is on screen. An
// authorization for that node cannot be reused on a different holder.
export function retentionOptions(status, steps, policy, selected, nowUnix) {
  const plan = status.plan;
  const p = plan.request.preview;
  if (
    !policy ||
    policy.configurationState !== "ACTIVE" ||
    policy.transferState !== "ACTIVE" ||
    policy.node !== selected.node ||
    policy.tenant !== selected.tenant ||
    policy.domain !== selected.domain ||
    plan.tenant !== selected.tenant ||
    p.domain !== selected.domain ||
    p.repository !== policy.repository ||
    p.epoch !== policy.writerEpoch ||
    !positive(policy.configurationRevision) ||
    !instant(policy.expiresUnix) ||
    !instant(policy.offlineUntilUnix) ||
    !id(policy.configurationDigest) ||
    policy.placement?.domain !== p.domain ||
    !bounded(policy.placement.allowedClasses) ||
    !policy.placement.allowedClasses.includes("trusted") ||
    !bounded(policy.placement.holders) ||
    !policy.placement.holders.includes(selected.node) ||
    !bounded(policy.nodes) ||
    policy.nodes.filter((n) => n?.id === selected.node).length !== 1 ||
    !policy.nodes.some((n) => n?.id === selected.node && n.class === "trusted") ||
    !bounded(policy.capabilities) ||
    status.state === "COMMAND_CONFLICT" ||
    status.state === "SETTLED" ||
    steps.steps.length >= 128
  )
    return [];
  const taken = new Set(steps.steps.map((item) => item.receipt.operationId));
  const options = [];
  function add(action, ref, earliest = 0) {
    const kind = action === "RETIRE" ? "maintenance" : "retention";
    const deadlines = policy.capabilities
      .filter((c) => Array.isArray(c?.kinds) && c.kinds.includes(kind) && instant(c.expiresUnix))
      .map((c) => c.expiresUnix);
    const limit = Math.min(
      nowUnix + 86400,
      policy.offlineUntilUnix,
      policy.expiresUnix,
      Math.max(0, ...deadlines),
    );
    // The form accepts whole UTC minutes only. The first representable
    // instant must be strictly after both the clock and the action start.
    if (Math.floor(limit / 60) <= Math.floor(Math.max(nowUnix, earliest) / 60)) return;
    options.push({ key: action + ":" + ref, action, ref, limit, earliest });
  }
  if (selected.node === p.window.node) {
    if (
      status.state === "READY_TO_SIGN" &&
      status.draft.targetConfigurationRevision === policy.configurationRevision &&
      nowUnix < p.window.expiresUnix &&
      !taken.has(p.operation)
    )
      add("RETIRE", p.operation, p.window.startUnix);
    // Staging is not execution. A rejected or expired CLOSE can leave a
    // receipt in the index while the plan still requires closure.
    if (allowed(status, { action: "CLOSE" })) add("CLOSE", p.operation);
  } else if (status.state === "WAITING_FOR_HOLDS" && nowUnix < p.window.expiresUnix) {
    for (const command of plan.request.holdCommands) if (!taken.has(command)) add("HOLD", command);
  } else if (status.state === "CLOSED_AWAITING_RELEASES") {
    for (const hold of status.holds) {
      if (hold.node === selected.node && ["HELD", "HOLD_UNCONFIRMED"].includes(hold.state))
        add("RELEASE", hold.holdDigest);
    }
  }
  return options;
}

// A retention preview is an observation, even if every generation meets the
// minimum. Validate the returned scope and the exact set of requested rows.
function checkSurvival(data, s, policy, request) {
  indexBody(data, s, "outpost-retention-coverage-1");
  const exact = (entry, keys) =>
    entry &&
    typeof entry === "object" &&
    !Array.isArray(entry) &&
    Object.keys(entry).length === keys.length &&
    keys.every((k) => Object.hasOwn(entry, k));
  check(
    exact(data, [
      "format",
      "authorization",
      "tenant",
      "domain",
      "repository",
      "epoch",
      "registryRevision",
      "minimumCopies",
      "evaluatedUnix",
      "generations",
    ]) &&
      id(data.repository) &&
      data.repository === policy.repository &&
      positive(data.epoch) &&
      data.epoch === policy.writerEpoch &&
      positive(data.registryRevision) &&
      instant(data.evaluatedUnix) &&
      data.minimumCopies === request.minimumCopies &&
      bounded(data.generations, 64) &&
      data.generations.length === request.generations.length,
  );
  const reports = new Map(),
    digests = new Set();
  for (const [i, row] of data.generations.entries()) {
    check(
      exact(row, ["generation", "state", "witnesses"]) &&
        row.generation === request.generations[i] &&
        bounded(row.witnesses, 7),
    );
    const n = row.witnesses.length;
    check(
      row.state === "CONFLICTING_EVIDENCE"
        ? n >= 2
        : row.state ===
            (n >= request.minimumCopies ? "OBSERVED_MINIMUM_MET" : "INSUFFICIENT_EVIDENCE"),
    );
    let previous = "";
    for (const w of row.witnesses) {
      check(
        exact(w, [
          "node",
          "reportDigest",
          "reportSequence",
          "observedUnix",
          "verifiedUnix",
          "configurationRevision",
        ]) &&
          id(w.node) &&
          w.node > previous &&
          w.node !== s.node &&
          request.nodes.includes(w.node) &&
          id(w.reportDigest) &&
          positive(w.reportSequence) &&
          positive(w.configurationRevision) &&
          instant(w.observedUnix) &&
          instant(w.verifiedUnix) &&
          w.verifiedUnix <= w.observedUnix &&
          w.observedUnix <= data.evaluatedUnix,
      );
      previous = w.node;
      const report = JSON.stringify([
        w.reportDigest,
        w.reportSequence,
        w.observedUnix,
        w.configurationRevision,
      ]);
      if (reports.has(w.node)) check(reports.get(w.node) === report);
      else {
        check(!digests.has(w.reportDigest));
        digests.add(w.reportDigest);
        reports.set(w.node, report);
      }
    }
  }
  return data;
}

export function createRetentionPanel({
  api,
  scope,
  state,
  language,
  blocked,
  currentAuthority,
  checkReport,
  readDomainPolicy,
  journal,
  readRetentionStep,
  encodeRetentionInput,
  matchesRetentionReceipt,
  matchesRetentionRelease,
}) {
  const $ = (key) => document.getElementById("retention-" + key);
  const tr = (key) => messages[key][language() === "ru" ? 1 : 0];
  const panel = $("owner"),
    choice = $("plan"),
    file = $("step-file");
  const now = () => Math.floor(Date.now() / 1000);
  const date = (value) =>
    new Date(value * 1000).toLocaleString(language(), { timeZoneName: "short" });
  let view = null,
    busy = false;
  function permitted() {
    const s = scope(),
      user = state.session;
    return (
      !state.loading &&
      id(s.tenant) &&
      id(s.domain) &&
      id(s.node) &&
      id(user?.actor) &&
      user.roles.includes("owner") &&
      user.scopes.some((x) => x.tenant === s.tenant && x.domain === s.domain)
    );
  }
  function present(v) {
    const s = scope();
    return (
      view === v &&
      !v.abort.signal.aborted &&
      v.epoch === state.epoch &&
      permitted() &&
      v.actor === state.session.actor &&
      v.scope.tenant === s.tenant &&
      v.scope.node === s.node &&
      v.scope.domain === s.domain
    );
  }
  function current(v) {
    return present(v) && choice.value === v.entry.operationId;
  }
  function element(tag, text) {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    return node;
  }
  function rows(target, values) {
    const dl = element("dl");
    for (const [key, value] of values) {
      dl.append(element("dt", tr(key)));
      const dd = element("dd");
      for (const text of Array.isArray(value) ? value : [value])
        dd.append(element("div", String(text)));
      dl.append(dd);
    }
    target.append(dl);
  }
  function feedback(node, key, ref) {
    node.dataset.state = key;
    node.dataset.level = ["invalid", "changed", "uncertain", "error", "blocked"].includes(key)
      ? "error"
      : "info";
    node.textContent = key ? tr(key) : "";
    if (ref)
      node.append(
        " ",
        tr("operation") + " ",
        element("code", ref.input.command.operationId),
        " · ",
        tr("digest") + " ",
        element("code", ref.requestDigest),
      );
  }
  function result(v, key, ref) {
    v.outcome = {
      key,
      ref: ref
        ? {
            input: { command: { operationId: ref.input.command.operationId } },
            requestDigest: ref.requestDigest,
          }
        : null,
    };
    feedback($("result"), key, ref);
  }
  function dismiss() {
    if (view) {
      view.edit++;
      view.review = null;
      view.file = null;
    }
    $("confirm").checked = false;
    $("send").disabled = true;
    $("summary").replaceChildren();
    $("action").textContent = "";
    $("review").hidden = true;
  }
  function clear() {
    dismiss();
    view?.abort.abort();
    view = null;
    choice.replaceChildren();
    choice.disabled = true;
    $("details").hidden = true;
    $("info").replaceChildren();
    $("staged").replaceChildren();
    exportChoice.replaceChildren();
    $("export-scope").textContent = "";
    feedback($("export-state"), "");
    until.value = until.min = until.max = "";
    file.value = "";
    file.disabled = true;
    $("step-review").disabled = true;
    feedback($("message"), "");
    feedback($("result"), "");
  }
  function enable(v) {
    const disabled =
      !v?.status ||
      v.mustRefresh ||
      busy ||
      v.reading ||
      blocked() ||
      v.status.state === "SETTLED" ||
      v.status.state === "COMMAND_CONFLICT" ||
      !current(v);
    const noSelection = disabled || v?.prepared || v?.review || !v?.options?.length;
    exportChoice.disabled = !!noSelection;
    until.disabled = !!noSelection || !exportChoice.value;
    $("export-save").disabled = until.disabled || !until.value || !until.validity.valid;
    file.disabled = disabled;
    $("step-review").disabled = disabled;
    $("send").disabled = disabled || !v.review || !$("confirm").checked;
    $("confirm").disabled = !!v?.sent;
    $("cancel").disabled = !!v?.sent;
    $("load").disabled = busy;
    choice.disabled = busy || !v?.index?.plans.length;
  }
  const exportChoice = $("export-choice"),
    until = $("export-until");
  const minute = (seconds) => new Date(Math.floor(seconds / 60) * 60000).toISOString().slice(0, 16);
  function exportFeedback(v, key) {
    v.selectionMessage = key;
    feedback($("export-state"), key);
  }
  function displayExport(v) {
    const selected = exportChoice.value;
    v.options = retentionOptions(v.status, v.steps, state.policy, v.scope, now());
    exportChoice.replaceChildren(new Option(tr("selectionChoose"), ""));
    for (const opt of v.options) {
      exportChoice.add(new Option(opt.action + " · " + tr(opt.action) + " · " + opt.ref, opt.key));
    }
    exportChoice.value = v.options.some((opt) => opt.key === selected) ? selected : "";
    $("export-scope").textContent = tr("node") + " " + v.scope.node;
    feedback($("export-state"), v.selectionMessage || (v.options.length ? "" : "selectionNone"));
  }
  function selectionWarning(v) {
    return exportChoice.value.startsWith("CLOSE:") &&
      v.steps.steps.some((x) => x.node === v.scope.node && x.kind === "retention")
      ? "priorClosure"
      : "";
  }
  function chooseExport() {
    const v = view;
    if (!v?.status || !current(v) || busy) return;
    const value = v.options.find((x) => x.key === exportChoice.value);
    until.value = until.min = until.max = "";
    if (value) {
      const start = Math.max(now(), value.earliest);
      until.min = minute(start + 60);
      until.max = minute(value.limit);
      until.value = minute(Math.min(value.limit, Math.max(start + 60, now() + 900)));
    }
    exportFeedback(v, selectionWarning(v));
    enable(v);
  }
  async function saveSelection() {
    const v = view;
    const key = exportChoice.value;
    const stamp = until.value;
    if (
      !v?.status ||
      !current(v) ||
      busy ||
      blocked() ||
      v.review ||
      v.reading ||
      v.mustRefresh ||
      !key ||
      v.prepared
    )
      return;
    const active = () =>
      current(v) &&
      !blocked() &&
      !v.mustRefresh &&
      !v.review &&
      !v.reading &&
      key === exportChoice.value &&
      stamp === until.value;
    busy = true;
    enable(v);
    exportFeedback(v, "selectionCheck");
    try {
      check(until.validity.valid && /^\d{4}-\d\d-\d\dT\d\d:\d\d$/.test(stamp));
      const expiry = Date.parse(stamp + ":00Z") / 1000;
      check(instant(expiry) && minute(expiry) === stamp && expiry > now());
      const signal = v.abort.signal;
      await currentAuthority(
        { type: "retention-step", tenant: v.scope.tenant, accessDomains: [v.scope.domain] },
        signal,
      );
      if (!active()) return;
      const freshPolicy = await api(
        `/api/v1/tenants/${v.scope.tenant}/nodes/${v.scope.node}/domains/${v.scope.domain}/policy`,
        { signal },
      );
      check(
        active() &&
          freshPolicy.configurationRevision === state.policy.configurationRevision &&
          freshPolicy.configurationDigest === state.policy.configurationDigest,
      );
      const fresh = await detail(v);
      check(
        active() &&
          fresh.status.state === v.status.state &&
          JSON.stringify(fresh.status.plan) === JSON.stringify(v.status.plan) &&
          JSON.stringify(fresh.steps.steps) === JSON.stringify(v.steps.steps),
      );
      const opt = retentionOptions(fresh.status, fresh.steps, freshPolicy, v.scope, now()).find(
        (row) => row.key === key,
      );
      check(opt && expiry <= opt.limit && expiry > opt.earliest);
      const release = opt.action === "RELEASE";
      const operationId =
        opt.action === "HOLD" || opt.action === "RETIRE"
          ? opt.ref
          : Array.from(crypto.getRandomValues(new Uint8Array(32)), (x) =>
              x.toString(16).padStart(2, "0"),
            ).join("");
      check(!fresh.steps.steps.some((x) => x.receipt.operationId === operationId));
      if (release) check(fresh.status.closure.digest === v.status.closure.digest);
      const bytes = await encodeRetentionInput(
        {
          plan: fresh.status.plan,
          policy: freshPolicy,
          operationId,
          action: opt.action,
          expiresUnix: expiry,
          ...(release ? { holdDigest: opt.ref, closureDigest: fresh.status.closure.digest } : {}),
        },
        now(),
      );
      check(active() && now() < expiry);
      const url = URL.createObjectURL(new Blob([bytes], { type: "application/json" }));
      try {
        const link = element("a");
        link.href = url;
        link.download = "outpost-retention-input.json";
        link.click();
      } finally {
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      }
      v.prepared = true;
      exportFeedback(v, "selectionDone");
    } catch {
      if (current(v)) exportFeedback(v, "selectionInvalid");
    } finally {
      busy = false;
      enable(view);
    }
  }
  function paintReview(v) {
    const r = v.review;
    if (!r) return;
    const c = r.input.command;
    $("action").textContent = tr(r.action);
    $("summary").replaceChildren();
    rows($("summary"), [
      ["status", r.action],
      ["tenant", c.tenant],
      ["domain", c.domain],
      ["plan", v.entry.operationId],
      ["actor", v.actor],
      ["node", r.input.node],
      ["operation", c.operationId],
      ["config", c.expectedConfigurationRevision],
      ["generations", r.generation ? [r.generation] : v.status.plan.request.preview.retire],
      ...(r.action === "RELEASE"
        ? [
            ["hold", r.holdDigest],
            ["closure", r.closureDigest],
          ]
        : []),
      ["expiry", date(c.expiresUnix)],
      ["fileDigest", r.fileDigest],
      ["digest", r.requestDigest],
    ]);
    $("review").hidden = false;
  }
  function paintDetails(v) {
    const s = v.status,
      p = s.plan.request.preview;
    const target = $("info"),
      stage = $("staged");
    target.replaceChildren();
    stage.replaceChildren();
    const values = [
      ["status", s.state],
      ["next", tr(s.state)],
      ["registry", s.registryRevision],
      ["tenant", v.scope.tenant],
      ["domain", v.scope.domain],
      ["plan", v.entry.operationId],
      ["retiring", v.entry.node],
      ["generations", p.retire],
      ["holds", s.plan.request.holdCommands],
      ["start", date(p.window.startUnix)],
      ["expiry", date(p.window.expiresUnix)],
      ["closeNeeded", tr(s.closeRequired ? "yes" : "no")],
    ];
    if (s.draft) {
      values.push(["minimum", s.draft.minimumCopies]);
      if (s.draft.missingGenerations.length) values.push(["missing", s.draft.missingGenerations]);
    }
    if (s.closure) values.push(["closure", s.closure.digest]);
    rows(target, values);
    for (const h of s.holds ?? []) {
      const attrs = [
        ["status", h.state],
        ["node", h.node],
        ["hold", h.holdDigest],
      ];
      if (h.release) attrs.push(["release", h.release.digest]);
      rows(target, attrs);
    }
    if (!v.steps.steps.length) stage.append(element("p", tr("noSteps")));
    for (const { node, kind, receipt: r } of v.steps.steps) {
      const details = element("details");
      details.append(element("summary", kind + " · " + tr("operation") + " " + r.operationId));
      rows(details, [
        ["node", node],
        ["actor", r.actor],
        ["digest", r.requestDigest],
        ["saved", date(r.stagedUnix)],
        ["seq", r.stagingRevision],
      ]);
      stage.append(details);
    }
    displayExport(v);
    paintReview(v);
    $("details").hidden = false;
  }
  function paint(v) {
    feedback($("message"), v.phase);
    if (v.index) {
      const value = choice.value;
      choice.replaceChildren(new Option(tr("choose"), ""));
      for (const plan of v.index.plans) {
        choice.add(new Option(plan.operationId + " · " + plan.node, plan.operationId));
      }
      choice.value = value;
    }
    if (v.status) paintDetails(v);
    if (v.outcome) feedback($("result"), v.outcome.key, v.outcome.ref);
    enable(v);
  }
  const survival = document.getElementById("survival");
  const field = (part) => document.getElementById("survival-" + part);
  let snapshot = null;
  function resetSurvival() {
    snapshot?.pending?.abort();
    snapshot = null;
    survival.hidden = true;
    for (const part of ["scope", "holders", "generations", "results", "message"])
      field(part).replaceChildren();
    field("message").dataset.state = "";
    field("inputs").hidden = true;
    field("check").disabled = true;
  }
  function options(part, items, max) {
    const labels = items.map((value) => {
      const label = element("label");
      const input = element("input");
      input.type = "checkbox";
      input.value = value;
      input.checked = items.length <= max;
      label.append(input, element("span", value));
      return label;
    });
    field(part).replaceChildren(...labels);
  }
  function survivalChoice(part, allowed, max) {
    const selected = Array.from(
      field(part).querySelectorAll("input:checked"),
      (input) => input.value,
    );
    return selected.length <= max && ids(selected) && selected.every((x) => allowed.has(x))
      ? selected
      : null;
  }
  function survivalRequest(v) {
    const holders = survivalChoice("holders", v.holders, 7),
      generations = survivalChoice("generations", v.generations, 64);
    if (!holders || !generations) return null;
    return {
      format: "outpost-retention-coverage-request-1",
      nodes: [v.s.node, ...holders].sort(),
      retiringNodes: [v.s.node],
      generations,
      minimumCopies: v.policy.retirementMinimumCopies,
    };
  }
  function survivalIdentity(s) {
    const p = state.policy,
      u = state.session;
    return (
      !state.loading &&
      id(u?.actor) &&
      id(s.node) &&
      id(s.tenant) &&
      id(s.domain) &&
      u.roles.some((role) => role === "owner" || role === "operator") &&
      u.scopes.some((x) => x.tenant === s.tenant && x.domain === s.domain) &&
      p?.node === s.node &&
      p.domain === s.domain &&
      p.tenant === s.tenant &&
      Array.isArray(p.placement?.holders) &&
      p.placement.holders.includes(s.node) &&
      p.nodes.some((x) => x.id === s.node && x.class === "trusted")
    );
  }
  function sameSelection(v) {
    const s = scope();
    return (
      snapshot === v &&
      survivalIdentity(s) &&
      v.s.tenant === s.tenant &&
      v.s.domain === s.domain &&
      v.s.node === s.node &&
      v.actor === state.session.actor &&
      v.epoch === state.epoch &&
      v.policy === state.policy &&
      v.report === state.report &&
      v.issue === state.reportIssue
    );
  }
  function readable(v) {
    const p = v.policy,
      r = v.report;
    return (
      !blocked() &&
      !v.issue &&
      p.transferState === "ACTIVE" &&
      id(p.configurationDigest) &&
      positive(p.configurationRevision) &&
      r?.node === v.s.node &&
      r.domain === v.s.domain &&
      r.tenant === v.s.tenant &&
      r.configurationRevision === p.configurationRevision &&
      r.inventoryState === "OBSERVED" &&
      r.state === "CURRENT" &&
      Array.isArray(r.generations)
    );
  }
  function renderSurvival(v) {
    const target = field("results"),
      status = field("message");
    const enabled = !v.reason && !!survivalRequest(v);
    const message = v.reason || v.outcome || (enabled ? "" : "survivalSelect");
    field("check").disabled = !!v.pending || !enabled;
    field("inputs").hidden = !!v.reason;
    status.dataset.state = message;
    status.textContent = message ? tr(message) : "";
    field("scope").replaceChildren();
    const facts = [["survivalExcluded", v.s.node]];
    if (v.reason !== "survivalNoPolicy")
      facts.push(["survivalMinimum", v.policy.retirementMinimumCopies]);
    rows(field("scope"), facts);
    const open = new Set(
      Array.from(
        target.querySelectorAll("article details[open]"),
        (n) => n.parentElement.dataset.generation,
      ),
    );
    target.replaceChildren();
    if (!v.result) return;
    rows(target, [
      ["survivalTime", date(v.result.evaluatedUnix)],
      ["survivalRevision", v.result.registryRevision],
    ]);
    for (const row of v.result.generations) {
      const line = element("article");
      line.dataset.generation = row.generation;
      line.dataset.state = row.state;
      line.dataset.count = String(row.witnesses.length);
      line.append(element("h4", tr(row.state)));
      rows(line, [
        ["survivalGeneration", row.generation],
        ["survivalCount", row.witnesses.length],
      ]);
      if (!row.witnesses.length) line.append(element("p", tr("survivalNoEvidence")));
      else {
        const detail = element("details");
        detail.open = open.has(row.generation);
        detail.append(element("summary", tr("survivalInfo")));
        for (const w of row.witnesses)
          rows(detail, [
            ["survivalHolder", w.node],
            ["survivalVerified", date(w.verifiedUnix)],
            ["survivalReportTime", date(w.observedUnix)],
            ["survivalConfig", w.configurationRevision],
            ["survivalReportSequence", w.reportSequence],
            ["survivalReport", w.reportDigest],
          ]);
        line.append(detail);
      }
      target.append(line);
    }
  }
  function syncSurvival() {
    const s = scope(),
      policy = state.policy,
      report = state.report;
    if (!survivalIdentity(s)) return resetSurvival();
    for (const n of survival.querySelectorAll("[data-retention]"))
      n.textContent = tr(n.dataset.retention);
    if (snapshot && sameSelection(snapshot) && !snapshot.reason && readable(snapshot))
      return renderSurvival(snapshot);
    resetSurvival();
    survival.hidden = false;
    const v = (snapshot = {
      s,
      policy,
      report,
      epoch: state.epoch,
      actor: state.session.actor,
      issue: state.reportIssue,
    });
    if (!positive(policy.retirementMinimumCopies) || policy.retirementMinimumCopies > 8)
      v.reason = "survivalNoPolicy";
    else if (!readable(v)) v.reason = "survivalStale";
    else {
      const holders = policy.nodes
        .filter(
          (n) =>
            n.class === "trusted" && policy.placement.holders.includes(n.id) && n.id !== s.node,
        )
        .map((n) => n.id)
        .sort();
      const generations = report.generations
        .filter((g) => g.target === s.node && g.status === "COMPLETE" && !g.metadataState)
        .map((g) => g.generation)
        .sort();
      v.holders = new Set(holders);
      v.generations = new Set(generations);
      if (!holders.length) v.reason = "survivalNoHolders";
      else if (!generations.length) v.reason = "survivalNoHistory";
      else if (
        !holders.every(id) ||
        !generations.every(id) ||
        v.holders.size !== holders.length ||
        v.generations.size !== generations.length
      )
        v.reason = "survivalStale";
      else {
        options("holders", holders, 7);
        options("generations", generations, 64);
      }
    }
    renderSurvival(v);
  }
  function changeSurvival() {
    const v = snapshot;
    if (!v || !sameSelection(v) || !readable(v)) return syncSurvival();
    v.pending?.abort();
    v.pending = v.outcome = v.result = null;
    renderSurvival(v);
  }
  async function submitSurvival(event) {
    event.preventDefault();
    const v = snapshot;
    if (!v || v.reason || v.pending || !sameSelection(v) || !readable(v)) return syncSurvival();
    const request = survivalRequest(v);
    if (!request) return changeSurvival();
    const controller = new AbortController(),
      { signal } = controller;
    v.pending = controller;
    v.result = null;
    v.outcome = "survivalStaging";
    renderSurvival(v);
    const active = () =>
      v.pending === controller &&
      !signal.aborted &&
      sameSelection(v) &&
      readable(v) &&
      JSON.stringify(request) === JSON.stringify(survivalRequest(v));
    const s = v.s;
    const authority = () =>
      currentAuthority(
        { ...s, actor: v.actor, type: "retention-coverage", accessDomains: [s.domain] },
        signal,
      );
    try {
      await authority();
      if (!active()) return;
      const reply = await api(`/api/v1/tenants/${s.tenant}/domains/${s.domain}/retention/preview`, {
        method: "POST",
        body: request,
        signal,
      });
      if (!active()) return;
      const result = checkSurvival(reply, s, v.policy, request);
      const policy = await readDomainPolicy(s, signal);
      if (!active()) return;
      if (
        policy.configurationDigest !== v.policy.configurationDigest ||
        policy.configurationRevision !== v.policy.configurationRevision ||
        policy.retirementMinimumCopies !== v.policy.retirementMinimumCopies ||
        policy.configurationState !== "ACTIVE" ||
        policy.transferState !== "ACTIVE" ||
        policy.repository !== v.policy.repository ||
        policy.writerEpoch !== v.policy.writerEpoch
      )
        throw new Error("CONFLICT");
      const latest = await api(
        `/api/v1/tenants/${s.tenant}/nodes/${s.node}/domains/${s.domain}/report`,
        { signal },
      );
      if (!active()) return;
      checkReport(latest, s, policy);
      if (
        latest.state !== "CURRENT" ||
        latest.inventoryState !== "OBSERVED" ||
        !id(latest.documentDigest) ||
        latest.documentDigest !== v.report.documentDigest ||
        latest.configurationRevision !== policy.configurationRevision
      )
        throw new Error("CONFLICT");
      await authority();
      if (!active()) return;
      v.result = result;
      v.outcome = "survivalRead";
    } catch (error) {
      if (!active()) return;
      v.outcome =
        {
          DENIED: "survivalDenied",
          UNAVAILABLE: "survivalMissing",
          BUSY: "survivalMissing",
          CONFLICT: "survivalChanged",
          OFFLINE: "survivalOffline",
        }[error.message] || "survivalFailed";
    } finally {
      if (snapshot === v && v.pending === controller) {
        const current = active();
        v.pending = null;
        if (current) renderSurvival(v);
        else if (sameSelection(v) && readable(v)) changeSurvival();
        else syncSurvival();
      }
    }
  }
  survival.addEventListener("change", changeSurvival);
  survival.addEventListener("submit", submitSurvival);
  window.addEventListener("pagehide", resetSurvival);
  window.addEventListener("pageshow", (event) => {
    if (event.persisted) syncSurvival();
  });
  function sync() {
    syncSurvival();
    const enabled = permitted();
    if (!enabled || (view && !present(view))) clear();
    panel.hidden = !enabled;
    for (const n of panel.querySelectorAll("[data-retention]"))
      n.textContent = tr(n.dataset.retention);
    if (view) {
      if (blocked() && view.review && !view.sent) dismiss();
      paint(view);
    } else enable(null);
  }
  function begin() {
    clear();
    const s = scope();
    view = {
      scope: s,
      actor: state.session.actor,
      epoch: state.epoch,
      abort: new AbortController(),
      edit: 0,
      phase: "loading",
      base: `/api/v1/tenants/${s.tenant}/domains/${s.domain}/retention/plans`,
    };
    paint(view);
    return view;
  }
  function fail(v) {
    if (!present(v)) return;
    clear();
    feedback($("message"), "error");
  }
  async function list() {
    if (!permitted() || busy) return;
    const v = begin();
    try {
      const index = await api(v.base, { signal: v.abort.signal });
      if (!present(v)) return;
      v.index = checkPlans(index, v.scope);
      v.phase = v.index.plans.length ? "listed" : "empty";
      paint(v);
    } catch {
      fail(v);
    }
  }
  async function detail(v) {
    const signal = v.abort.signal;
    // Both reads use the service's single large-response slot. Check the
    // revision pair after sequential reads and discard a superseded selection.
    const status = await api(v.url, { signal });
    check(current(v));
    const steps = await api(v.url + "/steps", { signal });
    return checkPlan(
      status,
      steps,
      v.scope,
      v.entry,
      v.status?.registryRevision ?? v.index.registryRevision,
    );
  }
  async function choose() {
    const index = view?.index,
      selected = choice.value;
    if (!index || busy || !present(view)) return;
    const v = begin();
    v.index = index;
    v.entry = index.plans.find((p) => p.operationId === selected);
    if (!v.entry) {
      v.phase = "listed";
      paint(v);
      return;
    }
    v.url = v.base + "/" + v.entry.operationId;
    paint(v);
    choice.value = selected;
    try {
      const state = await detail(v);
      if (!current(v)) return;
      Object.assign(v, state);
      v.phase = "ready";
      paint(v);
    } catch {
      fail(v);
    }
  }

  function find(steps, r) {
    return steps.steps.find((item) => item.receipt.operationId === r.input.command.operationId);
  }
  function matches(v, r, item) {
    return (
      item?.node === r.input.node &&
      item.kind === r.input.command.kind &&
      matchesRetentionReceipt(item.receipt, r, v.actor, v.entry.operationId)
    );
  }
  function resetFile() {
    if (!view || !view.status || busy) return;
    dismiss();
    view.reading = false;
    result(view, "");
    enable(view);
  }
  async function review() {
    const v = view;
    if (!v?.status || busy || v.reading || v.mustRefresh || !current(v) || blocked()) return;
    dismiss();
    const edit = v.edit;
    const selected = file.files[0];
    const active = () => current(v) && edit === v.edit && file.files[0] === selected && !blocked();
    try {
      check(selected?.size > 0 && selected.size <= 96 << 10);
      v.reading = true;
      enable(v);
      result(v, "reading");
      const proposal = await readRetentionStep(
        new Uint8Array(await selected.arrayBuffer()),
        v.actor,
        v.status.plan,
        now(),
      );
      if (!active()) return;
      const existing = find(v.steps, proposal);
      if (existing) {
        result(v, matches(v, proposal, existing) ? "existing" : "blocked", proposal);
        return;
      }
      if (!allowed(v.status, proposal, matchesRetentionRelease)) {
        result(v, "blocked");
        return;
      }
      v.file = selected;
      v.review = proposal;
      paintReview(v);
      result(v, "");
      $("action").focus();
    } catch {
      if (active()) result(v, "invalid");
    } finally {
      if (current(v) && edit === v.edit) {
        v.reading = false;
        enable(v);
      }
    }
  }
  async function store() {
    const v = view;
    const r = v?.review;
    if (!r || v.mustRefresh || busy || !current(v) || !$("confirm").checked || blocked()) return;
    const edit = v.edit;
    const source = journal();
    const active = () =>
      current(v) &&
      v.review === r &&
      v.edit === edit &&
      v.file === file.files[0] &&
      $("confirm").checked &&
      source === journal() &&
      !blocked();
    let sent = false,
      outcome = "changed";
    busy = true;
    enable(v);
    result(v, "submitting");
    try {
      if (!source || state.storageInvalid) throw new Error("STORAGE");
      // No signed command is copied into local storage. Serialize admission
      // across owner tabs, then bind the readback to these exact bytes.
      await source.dispatch(async () => {
        if (!active()) return;
        const signal = v.abort.signal;
        await currentAuthority(
          { type: "retention-step", tenant: v.scope.tenant, accessDomains: [v.scope.domain] },
          signal,
        );
        if (!active()) return;
        const fresh = await detail(v);
        if (
          !active() ||
          !allowed(fresh.status, r, matchesRetentionRelease) ||
          fresh.status.state !== v.status.state ||
          JSON.stringify(fresh.status.plan) !== JSON.stringify(v.status.plan) ||
          find(fresh.steps, r) ||
          r.input.command.expiresUnix <= now()
        )
          return;
        // The local check runs again in case a time window ended while waiting.
        const rechecked = await readRetentionStep(
          new Uint8Array(await v.file.arrayBuffer()),
          v.actor,
          fresh.status.plan,
          now(),
        );
        if (!active() || rechecked.requestDigest !== r.requestDigest) return;
        sent = true;
        v.sent = true;
        outcome = "uncertain";
        result(v, "sending", r);
        enable(v);
        try {
          const receipt = await api(v.url + "/steps", { method: "POST", body: r.input });
          if (
            matchesRetentionReceipt(receipt, r, v.actor, v.entry.operationId) &&
            receipt.stagingRevision > fresh.status.registryRevision
          ) {
            outcome = "stored";
            return;
          }
        } catch {
          /* A failure can occur after durable storage. Never replay the POST. */
        }
        if (!current(v)) return;
        const steps = checkSteps(
          await api(v.url + "/steps", { signal }),
          v.scope,
          v.entry,
          fresh.status.registryRevision,
        );
        const match = find(steps, r);
        if (matches(v, r, match) && match.receipt.stagingRevision > fresh.status.registryRevision)
          outcome = "stored";
      });
    } catch {
      // Do not infer rejection or completion from a transport or storage error.
    } finally {
      busy = false;
      v.sent = false;
      if (current(v)) {
        dismiss();
        file.value = "";
        v.file = null;
        v.mustRefresh = true;
        result(
          v,
          outcome,
          sent
            ? {
                input: { command: { operationId: r.input.command.operationId } },
                requestDigest: r.requestDigest,
              }
            : null,
        );
      }
      enable(view);
    }
  }
  exportChoice.addEventListener("change", chooseExport);
  until.addEventListener("input", () => {
    if (view?.status && !busy) {
      exportFeedback(view, selectionWarning(view));
      enable(view);
    }
  });
  $("load").addEventListener("click", list);
  $("export-save").addEventListener("click", saveSelection);
  choice.addEventListener("change", choose);
  file.addEventListener("change", resetFile);
  $("step-review").addEventListener("click", review);
  $("cancel").addEventListener("click", () => {
    if (view?.sent) return;
    dismiss();
    file.value = "";
    if (view) {
      view.file = null;
      result(view, "");
      enable(view);
    }
    if (!file.disabled) file.focus();
  });
  $("confirm").addEventListener("change", () => {
    if (view?.sent) return;
    if (busy) dismiss();
    enable(view);
  });
  $("send").addEventListener("click", store);
  window.addEventListener("pagehide", clear);
  return { sync, clear };
}
