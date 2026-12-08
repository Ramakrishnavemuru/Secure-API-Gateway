import {beforeEach,describe,expect,it,vi} from 'vitest'
import {fireEvent,render,screen,waitFor} from '@testing-library/react'
import Overview from '../pages/Overview'
import ApiExplorer from '../pages/ApiExplorer'
import Lab from '../pages/Lab'
import Reports from '../pages/Reports'
import SettingsPage from '../pages/Settings'
import {SecurityTestDashboard,VulnerabilityExplorer,BurpIntegration} from '../pages/SecurityPages'
import type {Status,User} from '../types'

const mocks=vi.hoisted(()=>({api:vi.fn(),raw:vi.fn(),download:vi.fn(),upload:vi.fn()}))
vi.mock('../services/api',()=>({api:mocks.api,rawRequest:mocks.raw,download:mocks.download,upload:mocks.upload,auth:{user:()=>({id:4,username:'analyst',roles:['Security Analyst']}),token:()=> 'local-test-token',clear:vi.fn(),save:vi.fn()}}))

const status:Status={mode:'vulnerable lab',lab_enabled:true,quota:'5 per minute',api_version:'v1',capabilities:{pdf_reports:true,burp_import_export:true,burp_desktop_presence:'not checked',database:'SQLite',access_token_minutes:15,refresh_token_days:7,lab_request_budget:6,lab_bind:'127.0.0.1'}}
const user:User={id:4,username:'analyst',roles:['Security Analyst']}
const run={id:'11111111-1111-4111-8111-111111111111',tester_id:4,status:'completed',scenarios:['bola'],started_at:'2026-11-03T10:00:00Z',completed_at:'2026-11-03T10:00:01Z',duration_ms:540,total:2,passed:2,weaknesses:1,error:null}
const finding={id:1,test_result_id:2,title:'Local lab: Broken Object Level Authorization',vulnerability_type:'API1: Broken Object Level Authorization',severity:'high',confidence:'high',summary:'Bob read Alice resource',endpoint:'/api/v1/vulnerable/accounts/101',user_role:'bob',potential_impact:'Cross-user access',remediation:'Enforce ownership checks',verification_status:'observed_local',manually_verified:false,remediation_status:'open',remediation_verified_at:null,source:'automated',notes:null,created_at:'2026-11-03T10:00:00Z',evidence:{status:200,body:{data:{id:101}}},attachments:[]}

beforeEach(()=>{mocks.api.mockReset();mocks.raw.mockReset();mocks.download.mockReset();mocks.upload.mockReset();mocks.raw.mockResolvedValue({status:200,payload:{data:{id:101}}});mocks.download.mockResolvedValue({blob:new Blob(['%PDF-test'],{type:'application/pdf'}),filename:'assessment.pdf'});Object.defineProperty(URL,'createObjectURL',{value:vi.fn(()=> 'blob:test'),configurable:true});Object.defineProperty(URL,'revokeObjectURL',{value:vi.fn(),configurable:true})})

describe('live dashboard flows',()=>{
 it('shows SQLite-derived overview metrics and activity',async()=>{
  mocks.api.mockResolvedValue({mode:'vulnerable lab',total_api_endpoints:42,total_security_tests:26,passed_tests:26,failed_tests:0,potential_vulnerabilities:7,confirmed_vulnerabilities:0,resolved_vulnerabilities:0,reports_generated:1,severity_distribution:[{name:'high',count:4}],findings_by_category:[{name:'API1',count:3}],comparison:{vulnerable_observations:7,secure_regression_failures:0,secure_controls_verified:17},authorization:{checks:8,passed:8,failed:0},finding_status:{secure_control_verified:0,open:7},trends:[{date:'2026-11-03',runs:1,passed:26,failed:0}],recent_activity:[run]})
  render(<Overview/>)
  expect(await screen.findByText('Security overview')).toBeInTheDocument()
  expect(screen.getByText('42')).toBeInTheDocument()
  expect(screen.getAllByText('26').length).toBeGreaterThan(0)
  expect(screen.getByText('Recent testing activity')).toBeInTheDocument()
 })
 it('loads operation schemas and sends a selected local request',async()=>{
  mocks.api.mockResolvedValue([{path:'/api/v1/accounts/<int:id_>',method:'GET',authentication:'access JWT',roles:[],request_schema:{},response_schema:{data:'JSON object'},example:'GET http://127.0.0.1:5001/api/v1/accounts/101',label:'Ownership required'}])
  render(<ApiExplorer/>)
  expect((await screen.findAllByText('Ownership required')).length).toBeGreaterThan(0)
  expect(screen.getByText('access JWT')).toBeInTheDocument()
  fireEvent.click(screen.getByRole('button',{name:/Send/}))
  await waitFor(()=>expect(mocks.raw).toHaveBeenCalledWith('/api/v1/accounts/101','GET',''))
  expect(await screen.findByText('HTTP 200')).toBeInTheDocument()
 })
 it('runs the selected vulnerable and secure comparison',async()=>{
  mocks.api.mockImplementation(async(path:string,options?:RequestInit)=>{
   if(path.endsWith('/scenarios'))return [{id:1,key:'bola',title:'BOLA / IDOR',description:'Ownership checks'}]
   if(path.includes('/comparisons'))return {run_id:run.id,items:[{scenario:'bola',category:'API1: Broken Object Level Authorization',lab_endpoint:'/api/v1/vulnerable/accounts/101',secure_endpoint:'/api/v1/accounts/101',expected_policy:'Only the owner may read',vulnerable_behavior:'HTTP 200',secure_behavior:'HTTP 404',test_outcome:'weakness_detected',evidence_summary:'Bob read Alice resource',remediation:'Enforce ownership checks',regression_result:'passed',finding_id:1,remediation_status:'open',test_user:'bob',resource_owner:'alice'}]}
   if(path.endsWith('/runs')&&options?.method==='POST')return run
   throw new Error(path)
  })
  render(<Lab status={status}/>)
  expect(await screen.findByText('Only the owner may read')).toBeInTheDocument()
  fireEvent.click(screen.getByRole('button',{name:/Run selected scenario/}))
  await waitFor(()=>expect(mocks.api).toHaveBeenCalledWith('/api/v1/security/testing/runs',{method:'POST',body:JSON.stringify({scenarios:['bola']})}))
  expect(screen.getByText('HTTP 404')).toBeInTheDocument()
 })
 it('runs selected checks and reviews persisted history',async()=>{
  mocks.api.mockImplementation(async(path:string,options?:RequestInit)=>{
   if(path.endsWith('/runs')&&options?.method==='POST')return run
   if(path.endsWith('/runs'))return [run]
   if(path.endsWith('/'+run.id))return {...run,results:[{id:2,test_id:'22222222-2222-4222-8222-222222222222',scenario_id:1,variant:'vulnerable',endpoint:'/api/v1/vulnerable/accounts/101',method:'GET',test_user:'bob',resource_owner:'alice',expected_status:200,actual_status:200,passed:true,outcome:'weakness_detected',classification:'API1: Broken Object Level Authorization',evidence_summary:'Bob read Alice resource',duration_ms:1,error:null,executed_at:'2026-11-03T10:00:00Z'}]}
   if(path.endsWith('/report'))return {run_id:run.id,total_checks:2}
   throw new Error(path)
  })
  render(<SecurityTestDashboard status={status}/>)
  expect(await screen.findByText('Execution history')).toBeInTheDocument()
  fireEvent.click(screen.getByRole('button',{name:'Review'}))
  expect(await screen.findByText('Bob read Alice resource')).toBeInTheDocument()
  fireEvent.click(screen.getByRole('button',{name:'Re-run'}))
  await waitFor(()=>expect(mocks.api).toHaveBeenCalledWith('/api/v1/security/testing/runs',{method:'POST',body:JSON.stringify({scenarios:['bola']})}))
 })
 it('filters findings and verifies a secure counterpart',async()=>{
  mocks.api.mockImplementation(async(path:string,options?:RequestInit)=>{
   if(path.endsWith('/findings'))return [finding]
   if(path.endsWith('/verify-remediation')&&options?.method==='POST')return {...finding,remediation_status:'secure_control_verified'}
   throw new Error(path)
  })
  render(<VulnerabilityExplorer status={status}/>)
  expect(await screen.findByText(finding.title)).toBeInTheDocument()
  fireEvent.change(screen.getByLabelText('Search findings'),{target:{value:'not present'}})
  expect(screen.getByText('No matching findings')).toBeInTheDocument()
  fireEvent.change(screen.getByLabelText('Search findings'),{target:{value:'accounts'}})
  fireEvent.click(screen.getByRole('button',{name:new RegExp(finding.title)}))
  fireEvent.click(screen.getByRole('button',{name:/Verify secure-route regression/}))
  await waitFor(()=>expect(mocks.api).toHaveBeenCalledWith('/api/v1/security/testing/findings/1/verify-remediation',{method:'POST'}))
 })
 it('generates a PDF from a stored run and exposes its download',async()=>{
  mocks.api.mockImplementation(async(path:string,options?:RequestInit)=>{
   if(path.endsWith('/runs'))return [run]
   if(path.endsWith('/reports')&&options?.method==='POST')return {id:'report-id'}
   if(path.endsWith('/reports'))return [{id:'22222222-2222-4222-8222-222222222222',run_id:run.id,tester_id:4,filename:'assessment.pdf',size_bytes:14000,sha256:'abc',created_at:'2026-11-03T10:00:00Z'}]
   throw new Error(path)
  })
  render(<Reports status={status}/>)
  expect(await screen.findByText('assessment.pdf')).toBeInTheDocument()
  fireEvent.click(screen.getByRole('button',{name:/Generate PDF/}))
  await waitFor(()=>expect(mocks.api).toHaveBeenCalledWith('/api/v1/security/testing/reports',{method:'POST',body:JSON.stringify({run_id:run.id})}))
  fireEvent.click(screen.getByRole('button',{name:/Download/}))
  await waitFor(()=>expect(mocks.download).toHaveBeenCalled())
 })
 it('changes theme preference and displays live configuration',async()=>{
  mocks.api.mockResolvedValue(user)
  const setTheme=vi.fn()
  render(<SettingsPage status={status} user={user} theme="light" setTheme={setTheme} refreshStatus={vi.fn()}/>)
  expect(await screen.findByText('15 min')).toBeInTheDocument()
  fireEvent.click(screen.getByRole('button',{name:'Dark'}))
  expect(setTheme).toHaveBeenCalledWith('dark')
 })
 it('exports Burp requests from the lab API',async()=>{
  mocks.api.mockResolvedValue({filename:'local_lab_repeater.txt',content:'GET /api/v1/accounts/101 HTTP/1.1'})
  render(<BurpIntegration status={status}/>)
  fireEvent.click(screen.getByRole('button',{name:/Raw Repeater request blocks/}))
  await waitFor(()=>expect(mocks.api).toHaveBeenCalledWith('/api/v1/security/testing/burp/export?format=repeater'))
 })
})
