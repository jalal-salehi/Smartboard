/* امضای ECDSA P-256 بدون نیاز به https یا WebCrypto */
const EC=(()=>{const P=0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn,N=0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n,G=[0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n,0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n];
const mod=(a,m)=>(a%m+m)%m,inv=(a,m)=>{let[r,s,x,y]=[mod(a,m),m,1n,0n];while(r){const q=s/r;[s,r]=[r,s-q*r];[y,x]=[x,y-q*x]}return mod(y,m)};
const add=(a,b)=>{if(!a)return b;if(!b)return a;let l;if(a[0]===b[0]){if(mod(a[1]+b[1],P)===0n)return null;l=(3n*a[0]*a[0]-3n)*inv(2n*a[1],P)}else l=(b[1]-a[1])*inv(b[0]-a[0],P);l=mod(l,P);const x=mod(l*l-a[0]-b[0],P);return[x,mod(l*(a[0]-x)-a[1],P)]};
const mul=(k,p)=>{let r=null;while(k){if(k&1n)r=add(r,p);p=add(p,p);k>>=1n}return r};
const K=[],H0=[];for(let n=2;K.length<64;n++){let p=true;for(let i=2;i*i<=n;i++)if(n%i==0){p=false;break}if(p){if(H0.length<8)H0.push((Math.sqrt(n)%1*2**32)>>>0);K.push((Math.cbrt(n)%1*2**32)>>>0)}}
const sha=str=>{const m=[...new TextEncoder().encode(str)],L=m.length*8;m.push(128);while(m.length%64!=56)m.push(0);for(let i=7;i>=0;i--)m.push(Math.floor(L/2**(8*i))&255);const h=H0.slice(),ro=(x,n)=>x>>>n|x<<32-n;
 for(let o=0;o<m.length;o+=64){const w=[];for(let i=0;i<64;i++)w[i]=i<16?(m[o+4*i]<<24|m[o+4*i+1]<<16|m[o+4*i+2]<<8|m[o+4*i+3])|0:(w[i-16]+(ro(w[i-15],7)^ro(w[i-15],18)^w[i-15]>>>3)+w[i-7]+(ro(w[i-2],17)^ro(w[i-2],19)^w[i-2]>>>10))|0;
  let[a,b,c,d,e,f,g,j]=h;for(let i=0;i<64;i++){const t=(j+(ro(e,6)^ro(e,11)^ro(e,25))+(e&f^~e&g)+K[i]+w[i])|0,u=((ro(a,2)^ro(a,13)^ro(a,22))+(a&b^a&c^b&c))|0;j=g;g=f;f=e;e=(d+t)|0;d=c;c=b;b=a;a=(t+u)|0}[a,b,c,d,e,f,g,j].forEach((v,i)=>h[i]=(h[i]+v)|0)}
 return BigInt('0x'+h.map(v=>(v>>>0).toString(16).padStart(8,'0')).join(''))};
const hex=v=>v.toString(16).padStart(64,'0'),rnd=()=>{for(;;){const v=BigInt('0x'+[...crypto.getRandomValues(new Uint8Array(32))].map(b=>b.toString(16).padStart(2,'0')).join(''));if(v>0n&&v<N)return v}};
return{gen(){const d=rnd(),Q=mul(d,G);return{d:hex(d),x:hex(Q[0]),y:hex(Q[1])}},pubOf(d){const Q=mul(BigInt('0x'+d),G);return{x:hex(Q[0]),y:hex(Q[1])}},
 sign(msg,d){for(;;){const k=rnd(),r=mod(mul(k,G)[0],N),s=mod(inv(k,N)*(sha(msg)+r*BigInt('0x'+d)),N);if(r&&s)return hex(r)+hex(s)}},
 verify(msg,sig,q){if(!/^[0-9a-f]{128}$/.test(sig))return false;const r=BigInt('0x'+sig.slice(0,64)),s=BigInt('0x'+sig.slice(64));if(!r||!s||r>=N||s>=N)return false;const w=inv(s,N),R=add(mul(mod(sha(msg)*w,N),G),mul(mod(r*w,N),[BigInt('0x'+q.x),BigInt('0x'+q.y)]));return!!R&&mod(R[0],N)===r}}})();
/* کلید عمومی: محتوای public-key.json (بخش key) اینجا قرار می‌گیرد. قفل با این کلید فعال است. */
const LIC_PUB={x:'0b9b3cbc7f6d97b149f32c1d66ad1fd8a144e15023f77b00efa284906496c940',y:'1af747e09d8cc15005f207acc3a386aecc2f9da1b122df390f3d4752a2afc57d'};
const LS=(k,v)=>{try{if(v===undefined)return localStorage[k]||'';localStorage[k]=v}catch(e){return''}};
const installId=()=>{let i=LS('licId');if(!i){i=[...crypto.getRandomValues(new Uint8Array(8))].map(b=>b.toString(16).padStart(2,'0')).join('').toUpperCase().match(/.{4}/g).join('-');LS('licId',i)}return i};
const unb=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
const shamsi=t=>new Intl.DateTimeFormat('fa-IR-u-ca-persian',{year:'numeric',month:'2-digit',day:'2-digit'}).format(t);
let LIC=null;
async function licRead(code){try{
 const[p,sig]=code.replace(/\s/g,'').split('.');
 if(!EC.verify(p,sig,LIC_PUB))return{err:'کلید نامعتبر است'};
 const d=JSON.parse(new TextDecoder().decode(unb(p))),now=Date.now();
 if(d.i!==installId())return{err:'این کلید برای دستگاه دیگری صادر شده است'};
 if(d.e&&now>d.e)return{err:'اعتبار لایسنس تمام شده است',d};
 if(now<Math.max(+LS('licT')||0,d.s)-864e5)return{err:'تاریخ دستگاه عقب‌تر از زمان واقعی است',d};
 return{d}}catch(e){return{err:'کلید نامعتبر است'}}}
async function licCheck(){if(!LIC_PUB)return;const code=LS('licK'),r=code?await licRead(code):{err:''};
 if(r.d&&!r.err){LIC=r.d;LS('licT',String(Math.max(+LS('licT')||0,Date.now())));if(!LS('licUser'))gate('user');else $('#lic')?.remove()}else{LIC=null;gate('key',r.err)}}
function gate(step,msg){let g=$('#lic');if(g&&g.dataset.step==step)return;g?.remove();g=document.body.appendChild(document.createElement('div'));g.id='lic';g.dataset.step=step;g.oncontextmenu=e=>e.stopPropagation();
 g.innerHTML=step=='user'?`<div><h3>نام کاربری</h3><input id="lu" maxlength="30" placeholder="نام کاربری خود را بنویسید"><button class="b s go">ثبت</button></div>`
 :`<div><h3>فعال‌سازی برنامه</h3><small>شناسهٔ نصب را برای توسعه‌دهنده بفرستید</small><output dir="ltr">${installId()}</output><button class="b s cp">کپی شناسه</button><textarea id="lk" dir="ltr" rows="4" placeholder="کلید لایسنس"></textarea><button class="b s ps">جای‌گذاری</button><button class="b s kb">کیبورد سیستم / برنامه</button><button class="b s go">فعال‌سازی</button><p class="er">${msg||''}</p><small>توسعه‌دهنده: جلال صالحی — <bdi>09911377734</bdi></small></div>`;
 const q=c=>g.querySelector(c);
 if(step=='user'){q('.go').onclick=()=>{const v=q('#lu').value.trim();if(!v)return toast('نام کاربری را بنویسید');LS('licUser',v);window.kbClose?.();g.remove()};return}
 q('.cp').onclick=()=>navigator.clipboard?.writeText(installId()).then(()=>toast('کپی شد'),()=>toast('کپی ممکن نیست'));
 q('.ps').onclick=async()=>{try{q('#lk').value=(await navigator.clipboard.readText()).trim()}catch(e){toast('کادر را لمس کنید و نگه دارید، سپس «جای‌گذاری» را بزنید')}};
 q('.kb').onclick=()=>{const p=LS('vkp')=='sys'?'app':'sys';q('#lk').focus();window.kbPref?.(p)};
 q('.go').onclick=async()=>{const c=q('#lk').value.trim(),r=await licRead(c);const old=LS('licK');
  /* کلید تازه‌تر، ساعت ثبت‌شده را بازنشانی می‌کند */
  if(r.d&&c!==old){const o=old?(await licRead(old)).d:null;if(!o||r.d.s>o.s){LS('licT',String(Date.now()));Object.assign(r,await licRead(c))}}
  if(r.err)return q('.er').textContent=r.err;LS('licK',c);window.kbClose?.();g.remove();licCheck()}}
function account(){const d=LIC,left=d&&d.e?Math.max(0,Math.ceil((d.e-Date.now())/864e5)):0,
 w=dlg(`<b>حساب کاربری</b><label>نام کاربری<input class="u" maxlength="30" style="width:100%;font:inherit;padding:8px;-webkit-user-select:text;user-select:text"></label><div class="inf"></div><button class="b s ok">ذخیره</button>${LIC_PUB?'<button class="b s ch">تغییر لایسنس</button>':''}<button class="b s no">بستن</button>`),q=c=>w.querySelector(c);
 q('.u').value=LS('licUser');const row=(a,b)=>{const p=q('.inf').appendChild(document.createElement('p')),s=p.appendChild(document.createElement('span')),v=p.appendChild(document.createElement('bdi'));s.textContent=a;v.textContent=b};
 row('شناسهٔ نصب',installId());if(d){row('دارندهٔ لایسنس',d.n);row('تاریخ صدور',d.d);row('تاریخ انقضا',d.e?shamsi(d.e):'نامحدود');if(d.e)row('روز باقی‌مانده',String(left))}else row('لایسنس','هنوز تنظیم نشده');
 q('.ok').onclick=()=>{LS('licUser',q('.u').value.trim());w.remove();toast('ذخیره شد')};q('.no').onclick=()=>w.remove();if(q('.ch'))q('.ch').onclick=()=>{w.remove();$('#lib').hidden=true;gate('key')}}
/* پوشه‌بندی درس‌ها (جدا از خود درس‌ها نگه داشته می‌شود) */
let FOLD='*';
const folders=()=>{try{return JSON.parse(LS('folders'))||{n:[],m:{}}}catch(e){return{n:[],m:{}}}},saveF=f=>LS('folders',JSON.stringify(f));
function libFolders(){const f=folders(),list=$('#llist');let bar=$('#fbar');if(!bar){bar=document.createElement('div');bar.id='fbar';list.before(bar)}bar.innerHTML='';if(FOLD!='*'&&FOLD&&!f.n.includes(FOLD))FOLD='*';
 const btn=(t,fn,cls)=>{const b=bar.appendChild(document.createElement('button'));b.className='b s '+(cls||'');b.textContent=t;b.onclick=fn};
 btn('حساب کاربری',account,'acc');[['*','همه'],['','بدون پوشه'],...f.n.map(n=>[n,n])].forEach(([v,t])=>btn(t,()=>{FOLD=v;libFolders()},FOLD===v?'on':''));
 const ask=old=>{const n=(prompt('نام پوشه',old||'')||'').trim();return n&&n!='*'&&!f.n.includes(n)?n:null};
 btn('پوشهٔ جدید',()=>{const n=ask();if(n){f.n.push(n);saveF(f);FOLD=n;libFolders()}});
 if(FOLD&&FOLD!='*'){btn('تغییر نام پوشه',()=>{const n=ask(FOLD);if(n){f.n[f.n.indexOf(FOLD)]=n;for(const k in f.m)if(f.m[k]==FOLD)f.m[k]=n;saveF(f);FOLD=n;libFolders()}});
  btn('حذف پوشه',()=>{if(confirm('پوشه حذف شود؟ درس‌ها باقی می‌مانند.')){f.n=f.n.filter(n=>n!=FOLD);for(const k in f.m)if(f.m[k]==FOLD)delete f.m[k];saveF(f);FOLD='*';libFolders()}})}
 list.querySelectorAll('.it').forEach(r=>{const k=r.dataset.k;r.querySelector('select')?.remove();const s=document.createElement('select');s.setAttribute('aria-label','پوشه');[['','بدون پوشه'],...f.n.map(n=>[n,n])].forEach(([v,t])=>s.add(new Option(t,v)));s.value=f.m[k]||'';s.onchange=()=>{f.m[k]=s.value;saveF(f);libFolders()};r.appendChild(s);r.hidden=FOLD!='*'&&(f.m[k]||'')!==FOLD})}
Object.assign(DIC,{'فعال‌سازی برنامه':'Activate the app','شناسهٔ نصب را برای توسعه‌دهنده بفرستید':'Send your installation ID to the developer','کپی شناسه':'Copy ID','کلید لایسنس':'License key','جای‌گذاری':'Paste','کیبورد سیستم / برنامه':'System / app keyboard','فعال‌سازی':'Activate','نام کاربری':'Username','حساب کاربری':'Account','تغییر لایسنس':'Change license','همه':'All','بدون پوشه':'No folder','پوشهٔ جدید':'New folder','تغییر نام پوشه':'Rename folder','حذف پوشه':'Delete folder','شناسهٔ نصب':'Installation ID','دارندهٔ لایسنس':'Licensed to','تاریخ صدور':'Issued','تاریخ انقضا':'Expires','نامحدود':'Unlimited','روز باقی‌مانده':'Days left','لایسنس':'License','هنوز تنظیم نشده':'Not configured yet'});
licCheck();setInterval(licCheck,60000);document.addEventListener('visibilitychange',()=>document.hidden||licCheck());
