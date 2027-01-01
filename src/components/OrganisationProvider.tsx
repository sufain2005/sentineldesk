"use client";

import React, { createContext, useContext, useState, useEffect } from "react";
import { usePathname } from "next/navigation";
import { DEMO_ORGANISATIONS, DEMO_ANALYST_USER } from "@/lib/tenant/constants";

interface Organisation {
  id: string;
  name: string;
  slug: string;
}

export interface UserProfileContext {
  id: string;
  name: string;
  email: string;
  role: "ADMIN" | "ANALYST";
  authorizedOrgIds: string[];
}

interface OrganisationContextType {
  currentOrg: Organisation;
  organisations: Organisation[];
  switchOrganisation: (orgId: string) => void;
  currentUser: UserProfileContext;
  isSimulatingUnauthorized: boolean;
  setSimulatingUnauthorized: (val: boolean) => void;
}

const OrganisationContext = createContext<OrganisationContextType | undefined>(undefined);

export function OrganisationProvider({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const [currentOrg, setCurrentOrg] = useState<Organisation>(DEMO_ORGANISATIONS[0]);
  const [currentUser, setCurrentUser] = useState<UserProfileContext>({
    id: DEMO_ANALYST_USER.id,
    name: DEMO_ANALYST_USER.name,
    email: DEMO_ANALYST_USER.email,
    role: "ANALYST",
    authorizedOrgIds: DEMO_ANALYST_USER.authorizedOrgIds,
  });
  const [isSimulatingUnauthorized, setSimulatingUnauthorized] = useState(false);

  useEffect(() => {
    if (pathname === "/fw/challenge" || pathname?.startsWith("/fw/challenge/")) {
      return;
    }
    async function syncSession() {
      try {
        const res = await fetch("/api/auth/me", { cache: "no-store" });
        if (res.ok) {
          const data = await res.json();
          if (data.authenticated && data.session) {
            const matchedOrg = DEMO_ORGANISATIONS.find(
              (o) => o.id === data.session.organisationId
            ) || {
              id: data.session.organisationId,
              name: data.session.organisationName,
              slug: data.session.organisationSlug,
            };
            setCurrentOrg(matchedOrg);
            setCurrentUser({
              id: data.session.userId,
              name: data.session.name,
              email: data.session.email,
              role: data.session.role,
              authorizedOrgIds: [data.session.organisationId],
            });
            return;
          }
        }
      } catch {
        // Fallback to local storage or defaults
      }

      const savedOrgId = localStorage.getItem("sentinel_active_org");
      if (savedOrgId) {
        const match = DEMO_ORGANISATIONS.find((o) => o.id === savedOrgId);
        if (match) {
          setCurrentOrg(match);
        }
      }
    }

    syncSession();
  }, [pathname]);

  const switchOrganisation = (orgId: string) => {
    const target = DEMO_ORGANISATIONS.find((o) => o.id === orgId);
    if (target) {
      setCurrentOrg(target);
      localStorage.setItem("sentinel_active_org", target.id);
    }
  };

  return (
    <OrganisationContext.Provider
      value={{
        currentOrg,
        organisations: DEMO_ORGANISATIONS,
        switchOrganisation,
        currentUser,
        isSimulatingUnauthorized,
        setSimulatingUnauthorized,
      }}
    >
      {children}
    </OrganisationContext.Provider>
  );
}

export function useOrganisation() {
  const ctx = useContext(OrganisationContext);
  if (!ctx) {
    throw new Error("useOrganisation must be used within an OrganisationProvider");
  }
  return ctx;
}
