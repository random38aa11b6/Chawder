const LOCALES={};
const LANGS=[['en','English','ltr'],['ckb','کوردی','rtl'],['ar','العربية','rtl'],['tr','Türkçe','ltr'],['fa','فارسی','rtl'],['ru','Русский','ltr']];
const types=['email','link','qr','file','screenshot'];
const flagged=new Set(['phishing','demo_phishing','malware_url','malware_file','suspicious']);
const state={lang:'en',page:'overview',kind:'qr',result:null,history:[],cases:[],caseId:null,incident:null,stream:null,preview:null,token:0};
const $=s=>document.querySelector(s);
const t=k=>LOCALES[state.lang]?.[k]??LOCALES.en?.[k]??k;
function el(tag,props={},...children){
 const node=document.createElement(tag);
 for(const [k,v] of Object.entries(props)) if(v!=null) node[k]=v;
 node.append(...children.flat().filter(x=>x!=null));
 return node;
}
const button=(key,fn,cls='')=>el('button',{onclick:fn,className:cls,type:'button'},t(key));
function select(values,fn,selected){
 const node=el('select',{onchange:e=>fn(e.target.value)});
 for(const [v,label] of values)node.append(el('option',{value:v},label));
 if(selected!=null)node.value=String(selected);
 return node;
}
async function api(path,method='GET',body){
 const json=body && !(body instanceof FormData);
 const response=await fetch('/api/'+path,{method,body:json?JSON.stringify(body):body,headers:json?{'Content-Type':'application/json'}:undefined});
 const data=await response.json();
 if(!response.ok)throw Error(data.error);
 return data;
}
function reportError(err){const output=$('#message');if(output)output.textContent=t(LOCALES.en?.[err.message]?err.message:'failed');}
function stopCamera(){state.stream?.getTracks().forEach(track=>track.stop());state.stream=null;}
function change(page){stopCamera();state.token++;state.page=page;render();}
function start(kind){state.kind=kind;state.result=null;state.preview=null;change('scan');}
async function refresh(){state.history=await api('history');state.cases=await api('cases');}
function render(){
 document.documentElement.lang=state.lang;
 document.documentElement.dir=LANGS.find(l=>l[0]===state.lang)[2];
 $('#language').value=state.lang;$('#language').ariaLabel=t('language');
 $('#local').textContent=t('local');
 $('#nav').replaceChildren(...['overview','scan','history','cases','face'].map(k=>button(k,()=>change(k),state.page===k?'active':'')));
 const root=$('#view');root.replaceChildren(
  el('h1',{},t(state.page==='overview'?'heading':state.page)),
  el('p',{id:'message',className:'muted',role:'status'})
 );
 if(state.page==='overview'){
  root.append(el('div',{className:'grid'},[...types.map(kind=>button(kind,()=>start(kind),'tile')),button('face',()=>change('face'),'tile')]),
   el('div',{className:'grid'},[['scans',state.history.length,'history'],['flagged',state.history.filter(item=>flagged.has(item.verdict)).length,'history'],['cases',state.cases.length,'cases']].map(([k,n,page])=>{
    const metric=button(k,()=>change(page),'tile');metric.prepend(el('strong',{className:'metric'},String(n)));return metric;
   })),
   el('section',{className:'panel'},el('h2',{},t('recent')),rows(state.history.slice(0,5))));
 }
 if(state.page==='scan')scanView(root);
 if(state.page==='history')historyView(root);
 if(state.page==='cases')caseView(root);
 if(state.page==='face')faceView(root);
}
function rows(items){
 return el('div',{},items.length?items.map(r=>el('div',{className:'row'},t(r.type),t(r.verdict),
  el('time',{dir:'ltr'},r.time),button('open',()=>{state.kind=r.type;state.result=r;state.preview=null;change('scan');}))):el('p',{},t('empty')));
}
function historyView(root){
 const type=select([['',t('all')],...types.map(k=>[k,t(k)])],update);
 type.ariaLabel=t('scan');
 const verdict=select([['',t('all')],...[...new Set(state.history.map(r=>r.verdict))].map(k=>[k,t(k)])],update);
 verdict.ariaLabel=t('evidence');
 const date=el('input',{type:'date',ariaLabel:t('date'),onchange:update});
 const list=el('div');
 function update(){list.replaceChildren(rows(state.history.filter(r=>(!type.value||r.type===type.value)&&(!verdict.value||r.verdict===verdict.value)&&(!date.value||r.time.startsWith(date.value)))));}
 root.append(el('div',{className:'bar'},type,verdict,date),list);update();
}
async function scan(kind,form,preview=null){
 const token=++state.token;
 stopCamera();$('#message').textContent=t('busy');
 try{
  const result=await api('scan/'+kind,'POST',form);
  await refresh();
  if(token!==state.token)return;
  state.result=result;state.preview=preview;render();
 }catch(err){if(token===state.token)reportError(err);}
}
function scanView(root){
 const kind=state.kind;
 root.append(el('div',{className:'bar'},types.map(k=>button(k,()=>start(k),kind===k?'active':''))));
 const form=el('form',{className:'input'});
 if(kind==='link'||kind==='email'){
  const control=el(kind==='link'?'input':'textarea',{name:'text',type:kind==='link'?'url':undefined,dir:'ltr',
   placeholder:t(kind==='link'?'linkHint':'emailHint'),ariaLabel:t(kind==='link'?'linkHint':'emailHint')});
  form.append(control);
 }
 if(kind!=='link')form.append(el('input',{type:'file',name:'upload',accept:kind==='email'?'.eml,message/rfc822':kind==='file'?'':'image/*',ariaLabel:t('upload')}));
 form.append(el('button',{className:'primary',type:'submit'},t('scan')));
 form.onsubmit=e=>{
  e.preventDefault();
  const data=new FormData(form), file=data.get('upload');
  scan(kind,data,(kind==='qr'||kind==='screenshot')&&file?.size?URL.createObjectURL(file):null);
 };
 const source=el('section',{className:'panel'},el('h2',{},t('input')),form);
 if(kind==='link'||kind==='email'||kind==='qr')source.append(el('div',{className:'bar'},button('sample',async()=>{
  const data=new FormData();
  if(kind==='qr'){
   try {const response=await fetch('/static/sample.png');if(!response.ok)throw Error();data.set('upload',await response.blob(),'poster.png');}
   catch(err){reportError(err);return;}
  }else data.set('text',kind==='link'?'https://wifi-renewal.example/connect':'From: Campus IT <notice@campus.example>\nReply-To: help@wifi-renewal.example\nSubject: Campus Wi-Fi renewal\n\nVisit https://wifi-renewal.example/connect');
  scan(kind,data,kind==='qr'?'/static/sample.png':null);
 })));
 if(kind==='qr')source.append(button('camera',async()=>{
  const token=state.token;
  try{
   stopCamera();
   const stream=await navigator.mediaDevices.getUserMedia({video:true,audio:false});
   if(token!==state.token){stream.getTracks().forEach(track=>track.stop());return;}
   state.stream=stream;
   source.querySelector('.camera')?.remove();
   const video=el('video',{autoplay:true,playsInline:true,srcObject:stream});
   source.append(el('div',{className:'preview camera'},video,button('capture',()=>{
    if(!video.videoWidth)return;
    const canvas=el('canvas',{width:video.videoWidth,height:video.videoHeight});
    canvas.getContext('2d').drawImage(video,0,0);
    canvas.toBlob(blob=>{if(!blob||token!==state.token)return;const data=new FormData();data.set('upload',blob,'camera.png');scan(kind,data,URL.createObjectURL(blob));});
   })));
  }catch{$('#message').textContent=t('camera_error');}
 }));
 if(state.preview){
  const image=el('img',{src:state.preview,alt:t(kind)});
  const preview=el('div',{className:'preview'},image);
  if(state.result?.regions?.length){
   const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');
   svg.setAttribute('viewBox','0 0 1000 1000');svg.setAttribute('preserveAspectRatio','none');
   for(const polygon of state.result.regions){
    const shape=document.createElementNS(svg.namespaceURI,'polygon');
    shape.setAttribute('points',polygon.map(([x,y])=>[x*1000,y*1000].join(',')).join(' '));svg.append(shape);
   }
   preview.append(svg);
  }
  for(const {url,box} of state.result?.hotspots??[]){
   const [x,y,w,h]=box;
   const target=button('destination',()=>{
    const data=new FormData();data.set('text',url);start('link');scan('link',data);
   },'hotspot');
   target.title=url;
   target.setAttribute('aria-label',t('destination'));
   Object.assign(target.style,{left:x*100+'%',top:y*100+'%',width:w*100+'%',height:h*100+'%'});
   preview.append(target);
  }
  source.append(preview);
 }
 const result=el('section',{className:'panel'},el('h2',{},t('evidence')));
 if(state.result)resultView(result,state.result);
 else result.append(el('p',{className:'muted'},t('ready')));
 root.append(el('div',{className:'split'},source,result));
}
function resultView(root,r){
 const tone=r.verdict==='suspicious'?'warning':flagged.has(r.verdict)?'danger':'';
 root.append(el('h3',{className:'verdict '+tone},t(r.verdict)));
 for(const f of r.findings){
  root.append(el('div',{className:'finding'},t(f.code),f.evidence?el('bdi',{className:'evidence',dir:'ltr'},f.evidence):null));
 }
 if(state.cases.length){
  const picker=select(state.cases.map(c=>[c.id,c.title]),()=>{},state.caseId);
  root.append(el('div',{className:'bar'},picker,button('add',async()=>{
   try{state.caseId=Number(picker.value);state.incident=await api('cases/'+state.caseId,'POST',{scan_id:r.id});$('#message').textContent=t('added');}
   catch(err){reportError(err);}
  })));
 }else root.append(button('create',()=>change('cases')));
 const answer=el('p',{className:'answer',role:'status'});
 const prompts=['why','next','compare'].map(intent=>button(intent,async()=>{
  answer.textContent=t('busy');
  try{
   const result=await api('ask/'+r.id,'POST',{intent,lang:state.lang,case_id:state.caseId});
   answer.textContent=result.answer??(t('fallback')+'\n'+(intent==='why'?r.findings.map(f=>t(f.code)).join('\n'):t(intent+'Answer')));
  }catch(err){answer.textContent=t('failed');}
 }));
 root.append(el('h3',{},t('assistant')),el('div',{className:'bar'},prompts),answer);
}
async function openCase(id){
 try{state.caseId=Number(id);state.incident=await api('cases/'+id);render();}
 catch(err){reportError(err);}
}
function caseView(root){
 const title=el('input',{placeholder:t('caseTitle'),ariaLabel:t('caseTitle'),required:true,maxLength:100});
 const create=el('form',{className:'bar'},title,el('button',{className:'primary'},t('create')));
 create.onsubmit=async e=>{
  e.preventDefault();
  try{const result=await api('cases','POST',{title:title.value});await refresh();await openCase(result.id);}
  catch(err){reportError(err);}
 };
 root.append(create);
 if(!state.cases.length)return;
 const picker=select([['',t('open')],...state.cases.map(c=>[c.id,c.title])],id=>{if(id)openCase(id);},state.caseId);
 picker.ariaLabel=t('cases');root.append(picker);
 if(!state.incident)return;
 const info=el('div',{className:'panel'}), graph=el('div',{className:'graph'});
 const replay=el('input',{type:'range',min:0,max:state.incident.scans.length,value:state.incident.scans.length,ariaLabel:t('replay')});
 const graphSelection=el('p',{role:'status'});
 function update(){
  const visible=state.incident.scans.slice(0,Number(replay.value));
  const ids=new Set(visible.map(r=>r.id));
  const links=state.incident.links.filter(l=>l.ids.filter(id=>ids.has(id)).length>1);
  graph.replaceChildren();
  const marks=new Map();
  for(const r of visible){
   const item=button(r.type,()=>{graphSelection.textContent=t(r.type)+' #'+r.id+' · '+t(r.verdict);});
   item.append(' #'+r.id);graph.append(item);marks.set(r.id,item);
  }
  const sev=Number(replay.value)?state.incident.timeline[Number(replay.value)-1]:'none';
  info.replaceChildren(el('h2',{},t('connections')),el('p',{className:'severity sev-'+sev,role:'status'},t('severity')+': ',el('strong',{},t('sev_'+sev))));
  for(const link of links){
   const host=el('button',{type:'button',dir:'ltr',onclick:()=>{
    graphSelection.textContent=t('pivot_'+link.kind)+': '+link.value+' · '+link.ids.filter(id=>ids.has(id)).map(id=>'#'+id).join(' / ');
   }},link.value);graph.append(host);marks.set(link.key,host);
   info.append(el('div',{className:'row'},el('small',{},t('pivot_'+link.kind)),el('bdi',{dir:'ltr'},link.value),t(link.state),...['confirmed','dismissed'].map(decision=>button(decision,async()=>{
    try{state.incident=await api('cases/'+state.caseId,'PATCH',{key:link.key,state:decision});update();}
    catch(err){reportError(err);}
   }))));
  }
  if(!links.length)info.append(el('p',{},t('empty')));
  requestAnimationFrame(()=>{
   const bounds=graph.getBoundingClientRect();
   const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');
   for(const link of links)for(const id of link.ids.filter(id=>ids.has(id))){
    const line=document.createElementNS(svg.namespaceURI,'line');
    [marks.get(id),marks.get(link.key)].forEach((item,i)=>{
     const rect=item.getBoundingClientRect();
     line.setAttribute('x'+(i+1),rect.left-bounds.left+rect.width/2);
     line.setAttribute('y'+(i+1),rect.top-bounds.top+rect.height/2);
    });
    line.setAttribute('class',link.state);svg.append(line);
   }
   if(graph.isConnected)graph.prepend(svg);
  });
 }
 replay.oninput=update;
 root.append(el('div',{className:'split'},el('section',{className:'panel'},graph,el('label',{},t('replay'),' ',replay),graphSelection),info));update();
}

function snap(video){
 const canvas=el('canvas',{width:video.videoWidth,height:video.videoHeight});
 canvas.getContext('2d').drawImage(video,0,0);
 return new Promise(resolve=>canvas.toBlob(resolve,'image/jpeg',0.85));
}
async function faceView(root){
 const token=state.token,mine=state.faceRender=(state.faceRender||0)+1;
 let status={engine:'unavailable',enrolled:0},profiles=[];
 try{status=await api('face/status');profiles=await api('face/profiles');}catch(err){reportError(err);}
 if(token!==state.token||mine!==state.faceRender)return;
 const note=el('p',{className:'muted',role:'note'},t('face_notice'));
 const engine=el('p',{className:status.engine==='ready'?'':'warning',role:'status'},t('face_engine_'+status.engine));
 const out=el('div',{className:'face-result',role:'status'});
 const video=el('video',{autoplay:true,playsInline:true,muted:true});
 const live=el('span',{className:'live hidden'},'● '+t('face_live'));
 const frame=el('div',{className:'preview camera'},video,live);
 const camera=button('face_start',async()=>{
  try{
   stopCamera();
   const stream=await navigator.mediaDevices.getUserMedia({video:true,audio:false});
   if(token!==state.token){stream.getTracks().forEach(x=>x.stop());return;}
   state.stream=stream;video.srcObject=stream;live.classList.remove('hidden');
  }catch{out.textContent=t('camera_error');}
 });
 function show(data){
  out.replaceChildren(el('h3',{className:'verdict '+(data.status==='match'?'':data.status==='no_match'?'warning':'danger')},
   t(data.status==='match'?'face_match':LOCALES.en['face_'+data.status]?'face_'+data.status:'failed')));
  if(data.profile){
   out.append(el('div',{className:'finding'},t('face_name'),el('bdi',{className:'evidence'},data.profile.name)),
    el('div',{className:'finding'},t('face_id'),el('bdi',{className:'evidence',dir:'ltr'},data.profile.student_id)),
    el('div',{className:'finding'},t('face_dept'),el('bdi',{className:'evidence'},data.profile.department)),
    el('div',{className:'finding'},t('face_score'),el('bdi',{className:'evidence',dir:'ltr'},String(data.score))));
  }
 }
 const check=button('face_check',async()=>{
  if(!state.stream||!video.videoWidth){out.textContent=t('face_start_hint');return;}
  out.textContent=t('face_checking');
  try{
   const form=new FormData();
   for(let i=0;i<3;i++){form.append('frames',await snap(video),'f'+i+'.jpg');if(i<2)await new Promise(r=>setTimeout(r,450));}
   const response=await fetch('/api/face/check',{method:'POST',body:form});
   if(token===state.token)show(await response.json());
  }catch{if(token===state.token)out.textContent=t('failed');}
 },'primary');
 const field=(key,extra={})=>el('input',{placeholder:t(key),ariaLabel:t(key),maxLength:80,required:true,...extra});
 const name=field('face_name'),sid=field('face_id',{dir:'ltr',maxLength:32,pattern:'[\\w\\-]+'}),dept=field('face_dept');
 const consent=el('input',{type:'checkbox'});
 const form=el('form',{className:'input'},name,sid,dept,el('label',{},consent,' ',t('face_consent')),el('button',{type:'submit'},t('face_enroll')));
 form.onsubmit=async e=>{
  e.preventDefault();
  if(!state.stream||!video.videoWidth){out.textContent=t('face_start_hint');return;}
  const data=new FormData();
  data.set('name',name.value);data.set('student_id',sid.value);data.set('department',dept.value);
  data.set('consent',String(consent.checked));data.set('upload',await snap(video),'enrol.jpg');
  const response=await fetch('/api/face/enroll',{method:'POST',body:data});
  const body=await response.json();
  if(token!==state.token)return;
  if(body.status==='enrolled'){state.page='face';render();return;}
  out.textContent=t(body.status==='no_face'||body.status==='multiple_faces'||body.status==='unavailable'||body.status==='bad_image'||body.status==='consent_required'?'face_'+body.status:'missing_input');
 };
 const list=el('div',{},profiles.length?profiles.map(p=>el('div',{className:'row'},el('bdi',{},p.name),el('bdi',{dir:'ltr'},p.student_id),
  button('face_delete',async()=>{await fetch('/api/face/profiles/'+p.id,{method:'DELETE'});render();}))):el('p',{className:'muted'},t('face_empty')));
 const wipe=button('face_delete_all',async()=>{await fetch('/api/face/profiles',{method:'DELETE'});render();});
 root.append(note,engine,el('div',{className:'split'},
  el('section',{className:'panel'},el('div',{className:'bar'},camera,check),frame,out),
  el('section',{className:'panel'},el('h2',{},t('face_enroll')),form,el('h3',{},t('face_enrolled')),list,profiles.length?wipe:null)));
}
const picker=$('#language');
for(const [code,label] of LANGS)picker.append(el('option',{value:code,lang:code},label));
picker.onchange=()=>{stopCamera();state.lang=picker.value;render();};
Promise.all(LANGS.map(([code])=>fetch('/static/locales/'+code+'.json').then(r=>r.json()).then(j=>{LOCALES[code]=j;}).catch(()=>{LOCALES[code]={};})))
 .then(()=>refresh()).catch(reportError).finally(render);
