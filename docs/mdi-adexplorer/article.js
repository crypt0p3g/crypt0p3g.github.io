const chapters = [...document.querySelectorAll('article h2')];
function update() {
  const current = chapters.filter(h => h.getBoundingClientRect().top <= innerHeight * .33).pop();
  document.querySelectorAll('nav a').forEach(link => {
    if (current && link.hash === '#' + current.id) link.setAttribute('aria-current','location');
    else link.removeAttribute('aria-current');
  });
  const percent = Math.min(1,scrollY / Math.max(1,document.documentElement.scrollHeight-innerHeight));
  document.querySelector('#progress').style.transform='scaleX('+percent+')';
}
addEventListener('scroll',update,{passive:true});
addEventListener('resize',update);
update();
document.querySelectorAll('.mobile a').forEach(a=>a.addEventListener('click',()=>document.querySelector('.mobile').open=false));
document.querySelectorAll('[data-copy]').forEach(btn => btn.addEventListener('click', async ()=>{
  const code=document.getElementById(btn.dataset.copy).querySelector('code');
  try { await navigator.clipboard.writeText(code.textContent); btn.textContent='Copied'; }
  catch {
    const range=document.createRange();
    range.selectNodeContents(code);
    const sel=getSelection();
    sel.removeAllRanges();sel.addRange(range);
    btn.textContent=document.execCommand('copy')?'Copied':'Selected';
  }
  setTimeout(()=>btn.textContent='Copy',1800);
}));
const dialog=document.querySelector('dialog'), image=dialog.querySelector('img');
if(dialog.showModal){
  document.querySelectorAll('figure a').forEach(a=>a.addEventListener('click',e=>{
    if(e.metaKey||e.ctrlKey||e.shiftKey||e.altKey)return;
    e.preventDefault();
    image.classList.remove('full');
    image.src=a.href; image.alt=a.firstElementChild.alt;
    dialog.showModal();
  }));
  image.addEventListener('click',()=>image.classList.toggle('full'));
  dialog.addEventListener('click',e=>{if(e.target===dialog)dialog.close()});
}
