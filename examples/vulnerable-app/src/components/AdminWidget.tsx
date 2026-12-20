"use client";

// R03: service_role JWT embedded in browser component
export const brokenAdminJwt = "eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9.eyJpc3MiOiAic3VwYWJhc2UiLCAicm9sZSI6ICJzZXJ2aWNlX3JvbGUiLCAiaWF0IjogMTcwMDAwMDAwMH0.SyntheticTestSignatureOnlyNotRealKey000001";

// Safe anon JWT (must NOT trigger R03)
export const safeAnonJwt = "eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9.eyJpc3MiOiAic3VwYWJhc2UiLCAicm9sZSI6ICJhbm9uIiwgImlhdCI6IDE3MDAwMDAwMDB9.SyntheticTestSignatureOnlyNotRealKey000001";

// R09: dynamic dangerouslySetInnerHTML without sanitization
export function BioPreview({ bioHtml }: { bioHtml: string }) {
  return <div dangerouslySetInnerHTML={{ __html: bioHtml }} />;
}
