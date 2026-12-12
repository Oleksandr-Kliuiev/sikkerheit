// Additional opt-in test data for the customer tools and administration screens. Never use the live API.
const at = hrs => new Date(Date.now() - hrs * 3600000).toISOString();
const page = items => ({ items, nextCursor: null });

export function customerTools(api) {
  const { id } = api;
  const staff = ['Kari Nordmann', 'Ola Nordmann', 'Helle Sæter Berg'].map((displayName, index) => ({
    entraUserId: ['kari', 'ola', 'helle'][index], displayName, roles: [['Admin'], ['Technician'], ['Reader']][index],
    active: index !== 2, lastSignInAt: index === 2 ? null : at(4 * (1 + index)),
  }));
  const key = { keyId: id(301), keyLabel: 'LAB-HV01' };
  const devices = ['LAB-01', 'LAB-02'];
  const revision = {
    id: id(303), number: '2-2026', state: 'draft', periodStart: at(24 * 150), periodEnd: at(2),
    performerIds: ['kari'], performers: [{ id: 'kari', name: staff[0].displayName }],
    work: ['Gjennomgått tilganger og fulgt opp manglende oppdateringer.'],
    checklist: [{ key: 'network', status: 'ok', note: 'Kontrollert.' }, { key: 'ups', status: 'attention', note: 'Batteri må byttes.' }],
    devices: [{ kind: 'switch', name: 'LAB-1', model: 'SW-24', version: '10.3', action: 'checked', note: null }],
    recommendations: [{ id:id(305), text:'Bytt batteri og test på nytt.', status:'in_progress', createdInRevisionId:id(304), updatedAt:at(20) }],
    metrics: ['SYS-003','SYS-002','WIN-002','SYS-005'].map((checkId, i) => ({ checkId, pass:12-i, fail:i, unknown:1, manual:false })),
    previousMetrics: [{ checkId:'SYS-003', pass:10, fail:2, unknown:1, manual:false }], previousNumber:'1-2026',
    createdAt:at(2), createdBy:'kari', finalizedAt:null, finalizedBy:null, revision:3,
  };
  const final = { ...revision, id:id(304), number:'1-2026', state:'final', periodStart:at(24*300),
    periodEnd:revision.periodStart, finalizedAt:revision.periodStart, finalizedBy:'kari', previousNumber:null };
  const installation = {
    ateraConnected:true, campaigns:[{ key:'demo', name:api.orgs[0].organization.name, ateraCustomerId:1,
      ateraFolderName:'Test', checkedAt:at(1), checkError:null, linkDays:7, unmatchedAgents:[],
      invitations:['help','draft','installed','sent'].map((state, i) => ({
        id:id(801+i), state, displayName:staff[i]?.displayName ?? 'Åse Nordli', email:'test-personnummer-' + i + '@example.invalid',
        createdAt:at(48), linkIssuedAt:i===1?null:at(22), expiresAt:i===1?null:at(-72),
        openedAt:i===1?null:at(12), downloadedAt:i===2?at(4):null, helpRequestedAt:i===0?at(5):null,
        helpReason:i===0?'admin_password':null, installedAt:i===2?at(3):null, machineName:i===2?'LAB-01':null, matchMethod:i===2?'automatic':null,
      })),
    }],
  };
  const accounts = ['test.kari','bruker.med.et.langt.brukernavn','gjest',...devices].map((name, i) => ({
    name, id:id(601+i), domain:'lab.example.invalid', kind:i<3?'user':'computer', enabled:i!==2, privileged:i===0, stale:i===1,
    operatingSystem:i<3?null:'Windows 11 Pro', lastLogonAt:at(i===1?2700:120), createdAt:at(4500),
  }));
  const feeds = new Map(Object.entries({
    staff:page(staff), installation, revisions:page([revision,final]), [revision.id]:revision, [final.id]:final,
    'managed-profiles': {enabled:false,profiles:[]},
    'windows-releases':page(['security_monthly','preview','security_oob'].map((kind, i) => ({
      kind, autoOffered:i===0, branchBuild:26000, ubr:500-i, kb:'KB000000' + i, securityMonth:'2026-10', releaseAt:at(200+i*120),
    }))),
    'directory-accounts': { inactiveDays:90, sources:[{...key, domain:accounts[0].domain, observedAt:at(6), complete:true, users:3, computers:2 }], items:accounts },
    'backup-upload-keys':page([{id:key.keyId, label:key.keyLabel, keyPrefix:'demo', createdAt:at(200),
      createdBy:id(701), revokedAt:null, lastUsedAt:at(1), lastObservedAt:at(2), workloads:2}]),
    'backup-workloads':page(['success','failed'].map((lastAttemptStatus,i) => ({
      ...key, id:'veeam-vbr:lab-hv01:' + ['daily','weekly-full-copy'][i], observedAt:at(2), complete:true,
      lastAttemptAt:at(4), lastAttemptStatus, lastSuccessAt:at(i===0?4:140),lastRestoreTestAt:null,lastRestoreTestResult:'unknown',
    }))),
  }));
  return feeds;
}
