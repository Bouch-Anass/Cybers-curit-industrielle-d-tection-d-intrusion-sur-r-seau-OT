const $ = s => document.querySelector(s);
const esc = x => String(x ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const num = x => Number(x || 0).toLocaleString('fr-FR');
const pct = x => `${(100 * Number(x || 0)).toFixed(1)} %`;
const stamp = x => x ? new Date(x).toLocaleString('fr-FR', {timeZone:'UTC',day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit'}) : '—';
const statusNames = {new:'Nouvelle',investigating:'En analyse',confirmed:'Confirmée',false_positive:'Faux positif',closed:'Clôturée'};
const severityNames = {unknown:'Impact inconnu',medium:'Moyenne',high:'Élevée',critical:'Critique'};
const categoryNames = {non_determine:'Non déterminée',ecart_conduit:'Écart de conduit'};
const severityBadge = severity => badge(severityNames[severity], ({critical:'red',high:'red',medium:'amber'})[severity]);
const names = {overview:"Vue d'ensemble",alerts:"Centre d'alertes",data:"Données & entraînement",models:"Évaluation des modèles",security:"Sécurité & intégration",audit:"Journal d'exécution"};
const state = {view:'overview', overview:null, datasets:[], models:[], alerts:{items:[],total:0}, audit:[], offset:0, filters:{}, selected:null, count:100, normal:80, attacks:20, rate:10, scenario:'corpus', polling:false};
let viewRequest = 0;
let dialogOpener = null;
let alertRequest = 0;

async function api(path, options={}) {
  const headers = {...options.headers};
  if(options.method && options.method !== 'GET') headers['X-OTIDS-Action']='local';
  if(options.body && !(options.body instanceof FormData)) {headers['Content-Type']='application/json'; options.body=JSON.stringify(options.body);}
  const response=await fetch('/v1'+path,{...options,headers});
  const data=await response.json();
  if(!response.ok) throw new Error(typeof data.detail === 'string' ? data.detail + (data.errors ? ': '+data.errors.map(e=>e.field+' '+e.message).join(', ') : '') : JSON.stringify(data.detail));
  return data;
}
function message(text,error=false){const el=$('#message'); el.textContent=text; el.className='message'+(error?' error':'');}
function clearMessage(){$('#message').className='message hidden';}
function badge(text, tone=''){return `<span class="badge ${tone}">${esc(text)}</span>`;}
function heading(kicker,title,subtitle,action=''){return `<div class="page-heading"><div><p class="eyebrow">${kicker}</p><h1>${title}</h1><p class="subtitle">${subtitle}</p></div>${action}</div>`;}
function empty(title,body){return `<div class="empty"><strong>${title}</strong><span>${body}</span></div>`;}
function filtersQuery(){return new URLSearchParams(Object.fromEntries(Object.entries(state.filters).filter(([,v])=>v))).toString();}
async function fetchState(){
  const [overview,datasets,models]=await Promise.all([api('/overview'),api('/datasets'),api('/models')]);
  Object.assign(state,{overview,datasets,models});
  $('#health').textContent=overview.model?'Inférence prête':'Modèle à préparer';
  $('#health-dot').className='dot'+(overview.model?'':' muted');
  $('#nav-count').textContent=num(overview.counts.new_alerts);
  const active=overview.jobs.filter(j=>['queued','running'].includes(j.state));
  $('#job-status').className='job-status'+(active.length?'':' hidden');
  $('#job-status').textContent=active.map(j=>`${j.kind==='training'?'Entraînement':'Rejeu'} · ${j.detail}`).join(' | ');
}
async function loadView(){
  const request = ++viewRequest;
  const view = state.view;
  const updates = {};
  if(view==='alerts'||view==='overview') updates.alerts=await api(`/alerts?${filtersQuery()}&offset=${view==='overview'?0:state.offset}&limit=${view==='overview'?5:20}`);
  if(view==='audit') updates.audit=await api('/audit');
  if(view==='security') updates.security=await api('/security');
  if(request !== viewRequest || view !== state.view) return;
  Object.assign(state, updates);
  render();
}
function render(){
  const active=document.activeElement;
  const content=$('#content');
  const focusSelector=content.contains(active)?controlSelector(active):null;
  document.querySelectorAll('[data-view]').forEach(button=>{
    const current=button.dataset.view===state.view;
    button.classList.toggle('active',current);
    if(current)button.setAttribute('aria-current','page');
    else button.removeAttribute('aria-current');
  });
  $('#breadcrumb-current').textContent=names[state.view];
  content.innerHTML=({overview:overviewView,alerts:alertsView,data:dataView,models:modelsView,security:securityView,audit:auditView}[state.view])();
  wire();
  if(focusSelector&&!active.isConnected){
    const replacement=visibleControl(focusSelector);
    if(replacement)replacement.focus({preventScroll:true});
    else if(active.id==='prev'||active.id==='next'){
      (visibleControl(active.id==='next'?'#prev':'#next')||content).focus({preventScroll:true});
    }else content.focus({preventScroll:true});
  }
}
function controlSelector(control){
  if(control.id)return '#'+CSS.escape(control.id);
  for(const name of ['data-filter','data-alert','data-go']){
    const value=control.getAttribute(name);
    if(value)return `[${name}="${CSS.escape(value)}"]`;
  }
  return null;
}
function visibleControl(selector){
  return [...$('#content').querySelectorAll(selector)].find(control=>control.getClientRects().length&&!control.disabled);
}
function alertStatus(status){
  return badge(statusNames[status],status==='confirmed'?'red':status==='new'?'amber':'green');
}
function alertAction(id){
  return `<button type="button" class="row-button" data-alert="${id}" aria-label="Examiner l’alerte ${id}">Examiner <span aria-hidden="true">↗</span></button>`;
}
function alertsTable(items){
  if(!items.length)return empty('Aucune alerte dans cette vue','Lancez un rejeu ou ajustez les filtres.');
  const tableRows=items.map(a=>`<tr><td><strong>ALT-${String(a.id).padStart(4,'0')}</strong><div class="muted small">${stamp(a.created)}</div></td><td><span class="tag">${esc(a.protocol.toUpperCase())}</span><div class="muted small">${esc(a.service)}</div></td><td><span class="score">${pct(a.score)}</span></td><td>${severityBadge(a.severity)}</td><td>${alertStatus(a.status)}</td><td>${alertAction(a.id)}</td></tr>`).join('');
  const cards=items.map(a=>`<li class="alert-card">
    <div class="alert-card-id"><strong>ALT-${String(a.id).padStart(4,'0')}</strong><span class="muted small">${stamp(a.created)} UTC</span></div>
    <div class="alert-card-badges">${severityBadge(a.severity)} ${alertStatus(a.status)}</div>
    <div class="alert-card-meta"><span class="tag">${esc(a.protocol.toUpperCase())}</span><span class="small">Score ${pct(a.score)}</span></div>
    ${alertAction(a.id)}
  </li>`).join('');
  return `<div class="table-wrap alert-table"><table><thead><tr><th>Alerte / heure UTC</th><th>Protocole</th><th>Score</th><th>Gravité</th><th>Statut</th><th>Action</th></tr></thead><tbody>${tableRows}</tbody></table></div><ul class="alert-cards" aria-label="Liste des alertes">${cards}</ul>`;
}
function timelineChart(){
  const rows=state.overview.timeline;if(!rows.length)return empty('En attente de trafic','Le graphe se remplit pendant le rejeu.');
  const max=Math.max(...rows.map(r=>r.flows),1), w=580,h=145, gap=w/Math.max(rows.length,5),bw=Math.min(gap*.45,40);
  return `<div class="wide-timeline"><svg class="chart" viewBox="0 0 650 195" role="img" aria-label="Nombre de flux et alertes par minute de rejeu">${[0,.5,1].map(f=>`<line x1="45" y1="${15+h*f}" x2="630" y2="${15+h*f}"/><text x="5" y="${18+h*f}">${Math.round(max*(1-f))}</text>`).join('')}${rows.map((r,i)=>`<rect x="${50+i*gap}" y="${160-h*r.flows/max}" width="${bw}" height="${h*r.flows/max}" rx="3" fill="#75ae98"/><rect x="${50+i*gap+bw*.25}" y="${160-h*r.alerts/max}" width="${bw*.5}" height="${h*r.alerts/max}" rx="2" fill="#bd775b"/><text x="${50+i*gap}" y="180">${esc(r.minute.slice(11))}</text>`).join('')}</svg><div class="legend"><span><i></i>Flux analysés</span><span><i class="red"></i>Alertes</span><span>Minutes UTC de rejeu</span></div></div>
  <div class="compact-timeline"><p class="small muted">Minutes récentes · UTC</p>
  <ul>${rows.slice(-5).map(r=>`<li><strong>${esc(r.minute.slice(11))}</strong><progress class="bar-track" max="${max}" value="${r.flows}" aria-hidden="true"></progress><span>${num(r.flows)} flux · ${num(r.alerts)} alertes</span></li>`).join('')}</ul></div>`;
}
function overviewView(){
  const o=state.overview,m=o.model,c=o.counts;
  const simulation=m?.prospective?.combined;
  const rate=simulation?.false_positive_rate ?? m?.test.false_positive_rate;
  const rateScope=simulation?'Simulation OT indépendante · modèle + règle':(m?.test_scope || (m?'Test interne du modèle':'Évaluation à réaliser'));
  return heading('SUPERVISION DU LABORATOIRE','Une vue claire sur les flux.','Détecter, comprendre et qualifier les comportements suspects.',`<button class="button" data-go="alerts">Ouvrir le centre d'alertes ↗</button>`)+
  `<div class="stats">${[["Flux analysés",num(c.flows),'Traces enregistrées dans le laboratoire','◫'],['Alertes générées',num(c.alerts),`${num(c.detections)} par le modèle · ${num(c.rule_only_alerts)} par la règle seule`,'◇'],['À qualifier',num(c.new_alerts),'Nouvelles alertes en attente','◷'],['Faux positifs',rate==null?'—':pct(rate),rateScope,'⌁']].map(([label,value,note,icon])=>`<div class="stat"><div class="stat-top">${label}<span class="stat-icon" aria-hidden="true">${icon}</span></div><div class="stat-value">${value}</div><div class="stat-note">${esc(note)}</div></div>`).join('')}</div>
  <div class="split-grid"><section class="panel activity-panel"><div class="panel-heading"><div><h2>Activité du laboratoire</h2><p class="subtitle">Volume observé au fil du rejeu</p></div>${badge('REJEU HORS LIGNE','green')}</div>${timelineChart()}</section>
  <section class="panel"><div class="panel-heading"><h2>Détecteur actif</h2>${badge(m?'ACTIF':'NON CONFIGURÉ',m?'green':'amber')}</div>${m?`<h3>${esc(m.selected_model)}</h3><dl class="model-info"><div><dt>Seuil de détection</dt><dd>${pct(m.threshold)}</dd></div><div><dt>Rappel · test</dt><dd>${pct(m.test.recall)}</dd></div><div><dt>F1 · test</dt><dd>${m.test.f1.toFixed(3)}</dd></div><div><dt>Inférence p95</dt><dd>${m.inference_p95_ms.toFixed(1)} ms</dd></div></dl><div class="model-foot">Version <span class="hash">${esc(m.run_id.slice(0,12))}</span> · ${esc(m.schema)}<br>Décision binaire. Le score n'est pas une probabilité calibrée.</div>`:empty('Préparez votre détecteur','Importez le corpus, entraînez puis activez le modèle.')}<button class="text-button" data-go="${m?'models':'data'}">${m?'Consulter les résultats':'Préparer le modèle'} →</button></section></div>
  <section class="panel"><div class="panel-heading"><div><h2>Rejouer un échantillon</h2><p class="subtitle">Validation de diagnostic ou scénario simulé de remplissage · rejeu hors ligne</p></div></div><div class="replay-controls"><label>Scénario<select id="replay-scenario"><option value="corpus" ${state.scenario==='corpus'?'selected':''}>Échantillon de diagnostic</option><option value="ot" ${state.scenario==='ot'?'selected':''}>Cellule OT simulée</option></select></label><label>Flux normaux<input id="replay-normal" type="number" min="0" max="1000" value="${state.normal}"></label><label>Flux d'attaque<input id="replay-attacks" type="number" min="0" max="1000" value="${state.attacks}"></label><label>Cadence cible<select id="replay-rate">${[1,10,25,50].map(n=>`<option value="${n}" ${n===state.rate?'selected':''}>${n} flux / s</option>`).join('')}</select></label><button id="replay" class="button primary" ${!m||o.jobs.some(j=>j.kind==='replay'&&['running','queued'].includes(j.state))?'disabled':''}>▷ Lancer le rejeu</button><button id="stop-replay" class="button">Arrêter le rejeu</button></div></section>
  <section class="panel"><div class="panel-heading"><div><h2>Dernières alertes</h2><p class="subtitle">Le contexte avant l'action</p></div><button class="text-button" data-go="alerts">Toutes les alertes →</button></div>${alertsTable(state.alerts.items)}</section>`;
}
function alertsView(){
  const option=(value,label,key)=>`<option value="${value}" ${state.filters[key]===value?'selected':''}>${label}</option>`;
  return heading('INVESTIGATION','Centre d’alertes','Filtrer les signaux, examiner le contexte et conserver chaque décision.',`<a class="button" href="/v1/exports/alerts.csv?${esc(filtersQuery())}" download>↓ Exporter les alertes filtrées</a>`)+
  `<section class="panel"><div class="filters"><label>Statut<select data-filter="status"><option value="">Tous les statuts</option>${Object.entries(statusNames).map(([v,l])=>option(v,l,'status')).join('')}</select></label><label>Gravité<select data-filter="severity"><option value="">Toutes</option>${Object.entries(severityNames).map(([v,label])=>option(v,label,'severity')).join('')}</select></label><label>Catégorie<select data-filter="category"><option value="">Toutes</option>${Object.entries(categoryNames).map(([v,label])=>option(v,label,'category')).join('')}</select></label><label>Protocole<select data-filter="protocol"><option value="">Tous</option>${['tcp','udp','icmp'].map(v=>option(v,v.toUpperCase(),'protocol')).join('')}</select></label><label>Depuis (UTC)<input data-filter="since" type="datetime-local" value="${esc((state.filters.since||'').slice(0,16))}"></label><label>Jusqu'à (UTC)<input data-filter="until" type="datetime-local" value="${esc((state.filters.until||'').slice(0,16))}"></label><button id="clear-filters" class="text-button">Réinitialiser</button></div></section>
  <section class="panel"><div class="panel-heading"><h2>${num(state.alerts.total)} alerte(s)</h2></div>${alertsTable(state.alerts.items)}<div class="filter-footer"><span>Affichage ${state.alerts.total?state.offset+1:0}–${Math.min(state.offset+20,state.alerts.total)} sur ${num(state.alerts.total)}</span><div><button id="prev" class="button" ${!state.offset?'disabled':''}>← Précédent</button> <button id="next" class="button" ${state.offset+20>=state.alerts.total?'disabled':''}>Suivant →</button></div></div></section><p class="small muted">La catégorie d'attaque n'est pas prédite. Le label d'origine du corpus apparaît uniquement dans le détail, comme vérité terrain de démonstration.</p>`;
}
function bars(entries,total=null){const maximum=total||Math.max(...entries.map(([,n])=>n),1);return entries.map(([k,v])=>`<div class="bar-row"><span class="bar-label">${esc(k)}</span><progress class="bar-track" max="${maximum}" value="${v}" aria-label="${esc(k)}"></progress><span class="bar-value">${num(v)}</span></div>`).join('');}
function dataView(){
  const d=state.datasets[0],q=d?.quality, busy=state.overview.jobs.some(j=>j.kind==='training'&&['queued','running'].includes(j.state));
  return heading('PIPELINE REPRODUCTIBLE','Des données au détecteur.','Import contrôlé, séparation des groupes et comparaison sur validation.')+
    `<div class="steps"><span><b>1</b>Importer & vérifier</span><span>→</span><span><b>2</b>Entraîner & comparer</span><span>→</span><span><b>3</b>Activer explicitement</span></div>
    <section class="panel"><div class="panel-heading"><div><h2>Importer le corpus</h2><p class="subtitle">CSV ToN_IoT · maximum 40 Mio · aucune adresse IP conservée dans les variables ML</p></div>${badge('SOURCE OFFICIELLE UNSW','green')}</div><div class="form-row"><button id="import-builtin" class="button primary">Importer le CSV officiel local</button><span class="small muted">ou</span><label>Choisir un autre CSV<input id="csv-file" type="file" accept=".csv"></label><button id="upload" class="button">Vérifier et importer</button></div><p class="small muted">Le fichier officiel est attendu dans <code>data/raw/train_test_network.csv</code>. Les colonnes requises et les valeurs sont contrôlées avant import.</p></section>
    ${q?`<div class="split-grid"><section class="panel"><div class="panel-heading"><h2>Qualité du dernier corpus</h2>${badge('VALIDÉ','green')}</div><p class="small">${esc(q.source_filename)}</p><div class="data-summary"><div><strong>${num(q.rows_raw)}</strong><span class="small muted">lignes source</span></div><div><strong>${num(q.rows_clean)}</strong><span class="small muted">lignes préparées</span></div><div><strong>${num(q.groups)}</strong><span class="small muted">paires d'hôtes</span></div></div><table><tbody><tr><td>Doublons bruts exacts</td><td>${num(q.exact_duplicates_raw)}</td></tr><tr><td>Vecteurs ambigus retirés à l’import</td><td>${num(q.ambiguous_feature_rows_removed)}</td></tr><tr><td>Doublons par groupe retirés</td><td>${num(q.within_group_duplicates_removed)}</td></tr><tr><td>Valeurs manquantes requises</td><td>${num(Object.values(q.missing_values).reduce((a,b)=>a+b,0))}</td></tr></tbody></table><p class="small muted">SHA-256 de la source</p><p class="hash">${esc(q.sha256)}</p></section><section class="panel"><h2>Classes après préparation</h2><p class="subtitle">Labels du corpus, utilisés pour l'évaluation</p>${bars(Object.entries(q.classes_clean))}</section></div>
    <section class="panel"><div class="panel-heading"><div><h2>Comparer quatre modèles</h2><p class="subtitle">Régression logistique, arbre, forêt et gradient boosting · graine 42</p></div><button id="train" class="button primary" ${busy||q.import_only?'disabled':''}>${q.import_only?'Importer le CSV pour entraîner':busy?'Entraînement en cours…':'Lancer l’entraînement'}</button></div><div class="callout">${esc(q.limitation)} Les vecteurs communs sont écartés de l'entraînement. Les réserves restent intactes. Le seuil et le modèle sont choisis sur validation ; le test reste réservé à l'évaluation finale.</div><p class="small muted">L'entraînement produit un candidat. Il ne remplace pas automatiquement le modèle actif.</p></section>`: `<section class="panel">${empty('Aucun corpus importé','Commencez par importer les données officielles ou un CSV compatible.')}</section>`}
    ${state.models.length?`<section class="panel"><div class="panel-heading"><h2>Dernier candidat disponible</h2><button class="button primary" data-go="models">Voir les résultats et activer →</button></div><p class="small">${esc(state.models[0].report.selected_model)} · terminé ${stamp(state.models[0].created)}</p></section>`:''}`;
}
function modelsView(){
  const handoff=`<section class="panel"><div class="panel-heading"><div><h2>Recevoir le modèle de Personne 2</h2><p class="subtitle">Export local de confiance · modèle, prétraitement et seuil conservés ensemble</p></div><div class="title-actions"><button id="import-model" class="button primary">Importer le modèle ToN_IoT</button><button id="import-ot-model" class="button">Importer le modèle OT</button></div></div><p class="small muted">Préparer un export avec <code>scripts/train_model.py</code> (ToN_IoT) ou <code>scripts/train_simulation.py</code> (simulation OT). Le guide indique comment sélectionner le dossier voulu. L'import vérifie les empreintes, le contrat et l'équivalence avec <code>predict()</code>, puis crée un candidat. Aucun fichier pickle provenant d'un tiers ne doit être placé dans ce dossier.</p></section>`;
  const candidate=state.models[0];if(!candidate)return heading('EXPÉRIMENTATION','Évaluation des modèles','Résultats mesurés, versions et limites.')+handoff+`<section class="panel">${empty('Aucune expérience terminée','Importez le modèle local de Personne 2 ou préparez une expérience.')}<button class="button" data-go="data">Préparer une expérience</button></section>`;
  const r=candidate.report,t=r.test,cm=t.confusion_matrix;
  const overlaps=r.split.train_test_endpoints;
  const prospective=r.prospective;
  const scenarioPanel=prospective?`<section class="panel"><h2>Simulation OT indépendante</h2><p class="small">${num(prospective.model.n)} flux · ${num(prospective.sessions)} sessions</p><div class="table-wrap"><table><thead><tr><th>Déclencheur</th><th>Faux positifs</th><th>Rappel</th></tr></thead><tbody>${[['Modèle',prospective.model],['Règle de conduit',prospective.conduit_rule],['Combinaison',prospective.combined]].map(([name,outcome])=>`<tr><td>${esc(name)}</td><td>${pct(outcome.false_positive_rate)}</td><td>${pct(outcome.recall)}</td></tr>`).join('')}</tbody></table></div></section>`:'';
  const observedTypes={...Object.fromEntries(Object.keys(r.dataset.classes_raw||{}).map(label=>[label,null])),...t.attack_detection};
  return heading('EXPÉRIMENTATION','Évaluation des modèles','Comparaison en validation groupée et résultats pour le corpus du modèle.',`<div class="title-actions">${candidate.active?`<a class="button" href="/v1/exports/metrics.json" download>↓ Métriques JSON</a>`:''}<button id="activate" class="button primary" ${candidate.active?'disabled':''}>${candidate.active?'✓ Modèle actif':'Activer ce candidat'}</button></div>`)+
    handoff+`<section class="panel"><div class="panel-heading"><div><h2>${esc(r.selected_model)}</h2><p class="subtitle">${esc(r.test_scope||'Test historique')} · Exécution ${esc(r.run_id.slice(0,12))} · ${stamp(r.completed_at)} · seuil ${pct(r.threshold)}</p></div>${badge(candidate.active?'ACTIF':'CANDIDAT',candidate.active?'green':'amber')}</div><div class="metric-grid">${[['Précision · test',pct(t.precision)],['Rappel · test',pct(t.recall)],['F1 · test',t.f1.toFixed(3)],['PR-AUC · test',t.pr_auc.toFixed(3)],['ROC-AUC · test',t.roc_auc.toFixed(3)],['Faux positifs · test',pct(t.false_positive_rate)]].map(([l,v])=>`<div><span class="small muted">${l}</span><strong>${v}</strong></div>`).join('')}</div>${t.false_positive_rate>.05?`<div class="callout">Le taux de faux positifs sur test dépasse la cible de 5 %. Ce résultat reste visible : une validation supplémentaire est nécessaire avant tout usage opérationnel.</div>`:''}</section>
    <div class="results-layout"><section class="panel"><h2>Comparaison sur validation groupée</h2><p class="small muted">${esc(r.selection_rule)}</p><div class="table-wrap"><table><thead><tr><th>Modèle</th><th>Rappel</th><th>F1</th><th>FPR</th><th>Durée</th></tr></thead><tbody>${r.models.map(m=>`<tr><td><strong>${esc(m.name)}</strong>${m.name===r.selected_model?'<div class="small muted">Sélectionné</div>':''}</td><td>${pct(m.validation.recall)}</td><td>${m.validation.f1.toFixed(3)}</td><td>${pct(m.validation.false_positive_rate)}</td><td>${m.training_seconds.toFixed(1)} s</td></tr>`).join('')}</tbody></table></div><p class="small muted">Cible FPR ≤ 5 % par pli. La sélection utilise les plis groupés.</p></section><section class="panel"><h2>Matrice de confusion · test</h2><p class="subtitle">${num(t.n)} observations réservées</p><table class="cm"><thead><tr><th>Réel ↓ / prédit →</th><th>Normal</th><th>Attaque</th></tr></thead><tbody><tr><th>Normal</th><td class="correct">${num(cm[0][0])}</td><td class="incorrect">${num(cm[0][1])}</td></tr><tr><th>Attaque</th><td class="incorrect">${num(cm[1][0])}</td><td class="correct">${num(cm[1][1])}</td></tr></tbody></table></section></div>
    <div class="split-grid"><section class="panel"><h2>Traçabilité des partitions</h2><p class="small muted">${esc(r.split.method)}</p><table><thead><tr><th>Partition</th><th>Flux</th><th>Groupes</th><th>Attaques</th></tr></thead><tbody>${Object.entries(r.split.partitions).map(([k,v])=>`<tr><td>${esc(k)}</td><td>${num(v.rows)}</td><td>${num(v.groups)}</td><td>${num(v.attacks)}</td></tr>`).join('')}</tbody></table><p class="small">Paires train/test communes : ${num(r.split.group_overlap['train/test'])} · Vecteurs train/test communs : ${num(r.split.feature_overlap['train/test'])} ${overlaps?`· Hôtes train/test communs : ${num(overlaps.shared_endpoints)}/${num(overlaps.test_endpoints)}`:''}</p><p class="small muted">Rechargement identique : ${r.reload_predictions_identical?'vérifié':'non vérifié'} · latence d'inférence p95 : ${r.inference_p95_ms.toFixed(1)} ms</p></section><section class="panel"><h2>Détection par label d'origine</h2><p class="subtitle">Taux d’alerte par label du corpus</p><table><thead><tr><th>Label</th><th>Effectif</th><th>Déclenchement</th></tr></thead><tbody>${Object.entries(observedTypes).map(([k,v])=>`<tr><td>${esc(k)}</td><td>${num(v?.support)}</td><td>${v?pct(v.alert_rate):'Absent du test'}</td></tr>`).join('')}</tbody></table></section></div>
    ${scenarioPanel}<section class="panel"><h2>Limites de cette expérience</h2><ul class="small muted">${r.limitations.map(s=>`<li>${esc(s)}</li>`).join('')}</ul><p class="small muted">Empreinte du modèle</p><p class="hash">${esc(r.model_sha256)}</p></section>`;
}
function auditView(){return heading('PREUVES D’EXÉCUTION','Chaque étape laisse une trace.','Imports, entraînements, activations, rejeux et décisions de triage.')+`<section class="panel"><div class="panel-heading"><h2>Journal du laboratoire</h2>${badge('APPEND-ONLY · APPLICATION','green')}</div><p class="small muted">Acteur : session-locale. Attribution multi-utilisateur et protection contre l'administrateur système à compléter.</p><div class="table-wrap"><table><thead><tr><th>Date UTC</th><th>Opération</th><th>Cible</th><th>Enregistrement</th></tr></thead><tbody>${state.audit.map(a=>`<tr><td>${stamp(a.created)}</td><td class="audit-action">${esc(a.action)}</td><td class="hash">${esc(a.target.slice(0,12))}</td><td class="audit-detail">${esc(a.detail)}</td></tr>`).join('')}</tbody></table></div>${state.audit.length?'':empty('Aucune opération enregistrée','Les premières preuves apparaîtront après l’import.')}</section>`;}
function securityView(){
  const s=state.security,m=s.model,labels={implemented:'Implémenté',design:'Conception proposée',planned:'À réaliser'};
  return heading('PERSONNE 3 · PROTECTION ET INTÉGRATION','Observer, expliquer, protéger.','État du prototype et stratégie de défense de l’architecture industrielle.',`<a class="button" href="/v1/exports/personne3.json" download>↓ Exporter le dossier de session</a>`)+
    `<section class="panel"><div class="panel-heading"><h2>Périmètre réellement démontré</h2>${badge('IDS PASSIF · LABORATOIRE','green')}</div><p>${esc(s.network_status)}</p><p class="small muted">${esc(s.plc_actions)}. ${esc(s.authentication)}.</p>${m?`<div class="callout">Modèle actif : ${esc(m.name)} · seuil ${pct(m.threshold)} · ${esc(m.test_scope)} : ${pct(m.test_fpr)} de faux positifs. ${m.prospective?`Simulation indépendante : ${pct(m.prospective.combined.false_positive_rate)} de faux positifs avec le modèle et la règle.`:(m.fpr_target_met_on_test?'Cible de 5 % respectée sur ce test.':'Cible de 5 % non atteinte.')}</div>`:empty('Inférence indisponible','Importer puis activer un modèle compatible.')}<button class="text-button" data-go="models">Recevoir et activer le modèle de Personne 2 →</button></section>
    <section class="panel"><div class="panel-heading"><div><h2>Architecture de protection proposée</h2><p class="subtitle">Référence de Personne 1 · équipements fictifs · aucun pare-feu réel déployé</p></div>${badge('CONCEPTION','amber')}</div><div class="zone-flow" aria-label="IT, pare-feu, DMZ, pare-feu, OT"><span>Entreprise IT</span><b>→</b><span>Pare-feu</span><b>→</b><span>DMZ / bastion</span><b>→</b><span>Pare-feu</span><b>→</b><span>Supervision OT / PLC</span></div><p class="small muted">Les échanges sont autorisés conduit par conduit. La DMZ héberge les relais nécessaires ; elle n'ouvre pas un passage général de l'IT vers les automates. Le collecteur IDS recevrait une copie passive du trafic ; le prototype actuel lit des fichiers CSV.</p><p class="small">Procédé : capteurs → PLC → actionneurs ; SCADA/HMI échange avec le PLC. Le modèle ne fait pas partie de la boucle de commande.</p></section>
    <section class="panel"><h2>Menace → détection → réduction du risque</h2><div class="table-wrap"><table><thead><tr><th>Menace</th><th>Comment observer ?</th><th>Comment réduire ?</th><th>État</th></tr></thead><tbody>${s.threats.map(t=>`<tr><td><strong>${esc(t.threat)}</strong></td><td>${esc(t.detect)}</td><td>${esc(t.reduce)}</td><td>${esc(t.status)}</td></tr>`).join('')}</tbody></table></div></section>
    <section class="panel"><h2>Mesures du prototype et mesures à compléter</h2><p class="small muted">« Implémenté » décrit le code présent. Les résultats des essais sont conservés séparément dans les preuves Personne 3.</p><div class="table-wrap"><table><thead><tr><th>Mesure</th><th>État</th><th>Portée et limite</th></tr></thead><tbody>${s.controls.map(c=>`<tr><td><strong>${esc(c.id)} · ${esc(c.name)}</strong></td><td>${badge(labels[c.status],c.status==='implemented'?'green':'amber')}</td><td>${esc(c.detail)}</td></tr>`).join('')}</tbody></table></div></section>
    <section class="panel"><h2>Réception du modèle actif</h2>${m?.handoff?`<p>Contrat ${esc(m.handoff.schema)} · ${num(m.handoff.samples_compared)} flux comparés · décisions identiques : ${m.handoff.decisions_match?'oui':'non'}.</p><p class="small muted">Prétraitement et seuil inchangés. La comparaison vérifie l'intégration, pas la généralisation du modèle.</p><p class="hash">SHA-256 : ${esc(m.handoff.model_sha256)}</p>`:empty('Aucune réception Personne 2 vérifiée pour le modèle actif','Utiliser l’import local sur la page Évaluation des modèles.')}</section>`;
}
async function showAlert(opener){
  const request=++alertRequest;
  const alert=await api('/alerts/'+opener.dataset.alert);
  if(request!==alertRequest)return;
  dialogOpener=opener;
  renderAlert(alert);
  const dialog=$('#detail-dialog');
  if(!dialog.open)dialog.showModal();
}
function renderAlert(a){
  state.selected=a;
  $('#detail-content').innerHTML=`<div class="detail-head"><div><p class="eyebrow">INVESTIGATION · ALT-${String(a.id).padStart(4,'0')}</p><h2 id="detail-title">Comportement suspect</h2></div><button id="close-detail" class="close" aria-label="Fermer le détail" autofocus>×</button></div><div class="detail-body"><div class="details-grid"><p><span class="small muted">Score du modèle</span><br><strong>${pct(a.score)}</strong> ${severityBadge(a.severity)}</p><p><span class="small muted">Statut actuel</span><br>${badge(statusNames[a.status])}</p><p><span class="small muted">Protocole / service</span><br>${esc(a.flow.proto)} / ${esc(a.flow.service)}</p><p><span class="small muted">Modèle</span><br><span class="hash">${esc(a.model_id.slice(0,12))}</span></p></div><div class="model-foot">Source : ${({replay:'rejeu du corpus',replay_ot:'simulation OT'})[a.source]||'API'} · ${stamp(a.created)} UTC<br>Catégorie : ${esc(categoryNames[a.category])} · Décision du modèle : ${esc(a.prediction)}<br>${a.observation?`Trajet : ${esc(a.observation.source_asset)} → ${esc(a.observation.destination_asset)} · observation : ${stamp(a.observation.observed_at)} UTC<br>`:''}Vérité terrain du rejeu : <strong>${esc(a.truth||'indisponible')}</strong><br>ATT&CK for ICS : ${esc(a.mitre.reason)}</div>${a.observation?.conduit_alert?`<h3>Écart observé</h3><p class="small">La règle a signalé l'opération « ${esc(a.observation.operation==='read'?'lecture':'écriture')} » sur ce conduit simulé.</p>`:''}${a.explanation.length?`<h3>Éléments de la décision du modèle</h3><p class="small muted">Variation du score après remplacement d'une variable par sa référence normale d'entraînement. Une valeur positive soutient le score initial ; ce n'est pas une explication causale.</p><div class="table-wrap"><table><thead><tr><th>Variable</th><th>Observé</th><th>Référence normale</th><th>Δ score</th></tr></thead><tbody>${a.explanation.map(e=>`<tr><td>${esc(e.feature)}</td><td>${esc(e.value)}</td><td>${esc(e.normal_reference)}</td><td>${e.score_delta>=0?'+':''}${(e.score_delta*100).toFixed(1)} pts</td></tr>`).join('')}</tbody></table></div>`:''}<h3>Qualifier l'alerte</h3><form id="triage-form"><label>Nouveau statut<select id="triage-status">${Object.entries(statusNames).map(([v,l])=>`<option value="${v}" ${v===a.status?'selected':''}>${l}</option>`).join('')}</select></label><label>Commentaire d'analyse<textarea id="triage-comment" required minlength="3" maxlength="1000" placeholder="Observation, contexte et justification de la décision…"></textarea></label><p class="small muted">Attribué à session-locale · chaque changement est horodaté.</p><div id="dialog-error" class="dialog-error" role="alert"></div><button class="button primary" type="submit">Enregistrer la qualification</button></form><h3 id="triage-history-title" tabindex="-1">Historique de qualification</h3>${a.history.map(h=>{const d=JSON.parse(h.detail);return `<div class="history-item"><strong>${esc(statusNames[d.previous])} → ${esc(statusNames[d.next])}</strong><p>${esc(d.comment)}</p><span class="muted">${stamp(h.created)} · ${esc(h.actor)}</span></div>`;}).join('')||'<p class="small muted">Aucune qualification enregistrée.</p>'}</div>`;
  $('#close-detail').onclick=()=>$('#detail-dialog').close();
  $('#triage-form').onsubmit=async event=>{
    event.preventDefault();
    const button=event.submitter;
    const update={status:$('#triage-status').value,comment:$('#triage-comment').value,expected_version:a.version};
    button.disabled=true;
    let updated;
    try{
      updated=await api('/alerts/'+a.id+'/status',{method:'PATCH',body:update});
    }catch(error){
      if(button.isConnected){
        $('#dialog-error').textContent=error.message;
        button.disabled=false;
        button.focus({preventScroll:true});
      }
      return;
    }
    if($('#detail-dialog').open&&state.selected?.id===a.id){
      renderAlert(updated);
      $('#triage-history-title').focus();
    }
    try{
      await fetchState();
      await loadView();
    }catch(error){
      message(error.message,true);
    }
  };
}
function bind(selector,fn){const el=$(selector);if(el)el.onclick=async()=>{el.disabled=true;clearMessage();try{await fn();}catch(e){message(e.message,true);}finally{if(el.isConnected)el.disabled=false;}};}
function setMenu(open){
  $('#nav-toggle').setAttribute('aria-expanded',String(open));
  $('#main-nav').toggleAttribute('data-open',open);
}
async function go(view){
  alertRequest++;
  state.view=view;
  state.offset=0;
  state.filters={};
  clearMessage();
  await loadView();
  if(state.view===view){
    setMenu(false);
    const content=$('#content');
    content.focus({preventScroll:true});
    window.scrollTo(0,0);
  }
}
function wire(){
  bind('#import-model',async()=>{message('Vérification du modèle local et du contrat en cours…');await api('/models/import-local',{method:'POST'});await fetchState();await loadView();message('Modèle de Personne 2 reçu et vérifié. Activer ce candidat reste une action séparée.');});
  bind('#import-ot-model',async()=>{message('Vérification du modèle OT en cours…');await api('/models/import-local?export=ot',{method:'POST'});await fetchState();await loadView();message('Modèle OT reçu. Il sera utilisé automatiquement pour le scénario « Cellule OT simulée ».');});
  document.querySelectorAll('[data-go]').forEach(b=>b.onclick=()=>go(b.dataset.go).catch(e=>message(e.message,true)));
  document.querySelectorAll('[data-alert]').forEach(b=>b.onclick=()=>showAlert(b).catch(e=>message(e.message,true)));
  document.querySelectorAll('[data-filter]').forEach(el=>el.onchange=async()=>{let value=el.value;if(value&&['since','until'].includes(el.dataset.filter))value += el.dataset.filter==='since'?':00.000Z':':59.999Z';state.filters[el.dataset.filter]=value;state.offset=0;try{await loadView();}catch(error){message(error.message,true);}});
  bind('#clear-filters',async()=>{state.filters={};state.offset=0;await loadView();});
  bind('#prev',async()=>{state.offset=Math.max(0,state.offset-20);await loadView();});
  bind('#next',async()=>{state.offset+=20;await loadView();});
  bind('#import-builtin',async()=>{message('Import et contrôles qualité en cours…');await api('/datasets/builtin',{method:'POST'});await fetchState();await loadView();message('Corpus importé. Contrôles de schéma et qualité terminés.');});
  bind('#upload',async()=>{const file=$('#csv-file').files[0];if(!file)throw new Error('Choisissez un fichier CSV.');const body=new FormData();body.append('file',file);await api('/datasets/import',{method:'POST',body});await fetchState();await loadView();message('CSV vérifié et importé.');});
  bind('#train',async()=>{const r=await api('/training',{method:'POST',body:{dataset_id:state.datasets[0].id}});message('Expérience lancée : '+r.job_id.slice(0,12));await fetchState();render();});
  bind('#activate',async()=>{await api(`/models/${state.models[0].id}/activate`,{method:'POST'});await fetchState();render();message('Modèle activé explicitement. Le rejeu est disponible.');});
  if($('#replay-normal'))$('#replay-normal').oninput=e=>state.normal=Number(e.target.value);
  if($('#replay-attacks'))$('#replay-attacks').oninput=e=>state.attacks=Number(e.target.value);
  if($('#replay-scenario'))$('#replay-scenario').onchange=e=>state.scenario=e.target.value;
  if($('#replay-rate'))$('#replay-rate').onchange=e=>state.rate=Number(e.target.value);
  bind('#replay',async()=>{state.normal=Number($('#replay-normal').value);state.attacks=Number($('#replay-attacks').value);state.rate=Number($('#replay-rate').value);const ok=n=>Number.isInteger(n)&&n>=0&&n<=1000;if(!ok(state.normal)||!ok(state.attacks))throw new Error('Choisissez de 0 à 1 000 flux de chaque type.');if(state.normal+state.attacks<1)throw new Error('Indiquez au moins un flux.');if(state.scenario==='ot_nominal')state.scenario='ot';await api('/replay',{method:'POST',body:{normal:state.normal,attacks:state.attacks,rate:state.rate,scenario:state.scenario}});await fetchState();await loadView();message('Rejeu lancé. Les alertes seront enregistrées au fil des flux.');});
  bind('#stop-replay',async()=>{await api('/replay/stop',{method:'POST'});message('Arrêt demandé. Les flux déjà traités sont conservés.');});
}
$('#nav-toggle').onclick=()=>setMenu($('#nav-toggle').getAttribute('aria-expanded')!=='true');
$('.sidebar').addEventListener('keydown',event=>{
  if(event.key==='Escape'&&$('#nav-toggle').getClientRects().length&&$('#main-nav').hasAttribute('data-open')){
    setMenu(false);
    $('#nav-toggle').focus();
  }
});
$('#detail-dialog').addEventListener('close',()=>{
  alertRequest++;
  const replacement=dialogOpener&&visibleControl(controlSelector(dialogOpener));
  state.selected=null;
  dialogOpener=null;
  (replacement||$('#content')).focus();
});
document.querySelectorAll('[data-view]').forEach(b=>b.onclick=()=>go(b.dataset.view).catch(e=>message(e.message,true)));
$('#refresh').onclick=async()=>{try{await fetchState();await loadView();message('Données actualisées.');}catch(e){message(e.message,true);}};
async function poll(){
  if(state.polling)return;state.polling=true;
  try{const wasBusy=state.overview?.jobs.some(j=>['queued','running'].includes(j.state));await fetchState();const busy=state.overview.jobs.some(j=>['queued','running'].includes(j.state));if((busy||wasBusy)&&!$('#detail-dialog').open&&!['INPUT','SELECT','TEXTAREA'].includes(document.activeElement?.tagName))await loadView();if(wasBusy&&!busy){const last=state.overview.jobs[0];message(last.detail,last.state==='failed');}}catch(e){$('#health').textContent='Connexion interrompue';$('#health-dot').className='dot muted';message('Le serveur ne répond plus. Les données affichées peuvent être anciennes. '+e.message,true);}finally{state.polling=false;}
}
(async()=>{try{await fetchState();await loadView();}catch(e){message(e.message,true);$('#content').textContent='Connexion indisponible. Démarrez le serveur local puis cliquez sur Actualiser.';}setInterval(poll,2000);})();
