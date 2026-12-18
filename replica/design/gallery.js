const el=id=>document.getElementById(id)
const states=[
 ['Ready to check your access','Complete the check before the link expires.','Check my access'],
 ['This link has expired','Return to Discord for a fresh link.','Restart preview'],
 ['Challenge failed','Try again or share this reference with staff.','Try again'],
 ['Please wait','Your previous link is still active.','On cooldown'],
 ['Role assignment pending','We will retry automatically. Keep this reference.','Queued'],
 ['Access granted','Return to your server.','Verified'],
 ['Verification paused','Contact a moderator for assistance.','Unavailable']]
function render(){
 const i=el('state').selectedIndex
 const [message,help,label]=states[i]
 el('message').textContent=message
 el('message').className=['','warning','danger','warning','warning','success','warning'][i]
 el('help').textContent=help
 el('ref').textContent=[2,4].includes(i)?'REF · SAMPLE-042':''
 el('verify').textContent=label
 el('verify').disabled=i>=3
}
el('state').onchange=render
el('verify').onclick=()=>{el('state').selectedIndex=el('state').selectedIndex===0?4:0;render()}
render()
const modal=document.querySelector('dialog')
function review(title,detail,label,done,danger=false){
 el('title').textContent=title
 el('detail').textContent=detail
 el('confirm').textContent=label
 el('confirm').className=danger?'destructive':'primary'
 el('confirm').onclick=()=>{modal.close();done()}
 modal.showModal()
}
el('cancel').onclick=()=>modal.close()
const limit=el('limit'), hint=el('hint')
function feedback(text,invalid=false){
 hint.textContent=text
 hint.className=invalid?'danger':''
 limit.setAttribute('aria-invalid',String(invalid))
}
el('policy').onreset=()=>feedback('Choose a whole number from 1 to 100.')
el('guild').onchange=()=>{limit.value='12';el('alert').checked=true;feedback('Sample defaults loaded.')}
el('policy').onsubmit=e=>{
 e.preventDefault()
 if(!limit.validity.valid){feedback('Enter a whole number from 1 to 100.',true);limit.focus();return}
 feedback('Review the proposed settings.')
 review('Save policy?',el('guild').value+' · '+limit.value+' joins per minute · Alerts '+(el('alert').checked?'on':'off'),'Save preview',()=>feedback('Sample policy saved.'))
}
const cases=[['Join surge','Review','warning','18 joins in one minute. Check the audit log.'],['Role isolation','Active','danger','Posting access removed. Release restores eligible roles.'],['Channel restore','Resolved','success','Channel permissions reconciled.']]
const table=document.querySelector('table')
function list(){
 const i=el('view').selectedIndex
 table.hidden=[1,2,4].includes(i)
 el('notice').textContent=['','No incidents in this period.','Loading sample cases…','Outdated data. Switch to All cases to refresh.','Cases unavailable. Select All cases to retry.'][i]
 const body=table.tBodies[0]
 body.replaceChildren()
 cases.forEach(([name,status,tone,detail],j)=>{
 const row=body.insertRow()
 row.insertCell().textContent=name
 const badge=row.insertCell()
 badge.className=tone
 badge.textContent=status
 const btn=document.createElement('button')
 btn.textContent='#10'+(8-j)
 btn.setAttribute('aria-label','Inspect '+name+' '+btn.textContent)
 row.insertCell().append(btn)
 btn.onclick=()=>{
 const release=status==='Active'&&i===0
 review(name,detail,release?'Release member':'Close',()=>{
 if(release){cases[j][1]='Released';cases[j][2]='success';cases[j][3]='Eligible roles restored.';list();table.querySelectorAll('button')[j].focus();el('notice').textContent='Sample member released.'}
 },release)
 }
 })
}
el('view').onchange=list
list()
el('login').onclick=()=>{el('access').textContent='Sign-in denied. Use a server owner account.'}