const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const html=fs.readFileSync('panel/templates/index.html','utf8');
const ids=Array.from(html.matchAll(/\bid="([a-zA-Z0-9_-]+)"/g),m=>m[1]);
const mock=Object.fromEntries(ids.map(k=>[k,{value:'',classList:{add(){},remove(){}}}]));
const ctx=vm.createContext({document:{getElementById(k){assert.ok(k in mock,k);return mock[k]},addEventListener(){}},window:{addEventListener(){}},console,assert});
const script=html.split('<script>')[1].split('</script>')[0];
vm.runInContext(script,ctx);
vm.runInContext(`(async()=>{
 const user={id:1,username:'demo',email:'demo',up:20,down:30,limit_gb:20,enable:1,expiry_date:'2040-03-10',expiry_time:Date.parse('2040-03-10T13:04Z'),max_logins:3,note:'mine',status:'Active',online_ips:[]};
 clientsCache=[user];sshCache=[user];renderClientsTable();renderSSH();
 assert.match(el('clientsTbody').innerHTML,/editPlan/);
 assert.match(el('sshUsersTbody').innerHTML,/Usage link/);
 let call,err;api=async (url,o)=>{call={url,...JSON.parse(o.body)};return {message:'ok'}};
 showToast=(msg,kind)=>{if(kind==='error')err=msg};loadClients=loadSsh=()=>{};
 const save=async()=>{await savePlan({preventDefault(){}});assert.equal(err,undefined)};
 editPlan(1);el('planLimit').value='0.125';await save();assert.equal(call.limit_gb,0.125);assert.equal(call.expiry_date,undefined);
 for(const ssh of [true,false]){
 editPlan(1,ssh);
 const end=el('planEnd');Object.defineProperty(end,'valueAsDate',{configurable:true,get(){return this.value?new Date(this.value):null}});
 moveEnd(-7);await save();assert.equal(call.expiry_date,'2040-03-03');
 assert.equal(call.url,ssh?'/api/ssh/users/1':'/api/clients/1');
 moveEnd(30);await save();assert.equal(call.expiry_date,'2040-04-02');
 moveEnd(0);await save();assert.equal(call.expiry_date,'');
 }
 console.log('Client and SSH form data, rendering, date arithmetic OK');
})()`,ctx).catch(e=>{console.error(e);process.exitCode=1});
