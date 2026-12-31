// Demo organisations for prototype / development fallback
export const DEMO_ORGANISATIONS = [
  {
    id: "org_acme_corp",
    name: "Acme Corp (FinTech)",
    slug: "acme-corp",
  },
  {
    id: "org_cybershield",
    name: "CyberShield Logistics",
    slug: "cybershield",
  },
];

// Demo Analyst who belongs ONLY to Acme Corp by default
export const DEMO_ANALYST_USER = {
  id: "usr_analyst_alex",
  name: "Alex Chen",
  email: "alex.chen@sentineldesk.internal",
  authorizedOrgIds: ["org_acme_corp"], // Notice: NOT a member of org_cybershield!
};
