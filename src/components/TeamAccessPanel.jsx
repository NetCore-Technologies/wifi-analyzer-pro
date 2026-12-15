import { useCallback, useEffect, useState } from "react";
import { Search } from "lucide-react";
import { apiFetch } from "../lib/api.js";
import { useAuth } from "../auth/AuthContext.jsx";

const API_BASE = window.location.protocol + "//" + window.location.hostname + ":199";
const ROLES = [
  { value: "admin", label: "Administrator" },
  { value: "network_admin", label: "Network administrator" },
  { value: "analyst", label: "Analyst" },
  { value: "viewer", label: "Read-only viewer" },
];

const styles = {
  panel: { color: "#f1f5fb", display: "grid", gap: 16 },
  card: { background: "#111624", border: "1px solid #29374d", borderRadius: 10, padding: 16 },
  muted: { color: "#a8b6ca", fontSize: 12 },
  input: { boxSizing: "border-box", width: "100%", minWidth: 0, background: "#090c15", color: "#f1f5fb", border: "1px solid #435775", borderRadius: 7, padding: "9px 10px", fontSize: 12 },
  button: { border: "1px solid #ff8359", borderRadius: 7, background: "rgba(255,131,89,.12)", color: "#ff8359", padding: "9px 12px", fontWeight: 700, fontSize: 12, cursor: "pointer" },
};

async function readResponse(response) {
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || `Request failed (HTTP ${response.status})`);
  return data;
}

export default function TeamAccessPanel() {
  const { identity } = useAuth();
  const availableRoles = identity?.role === "owner" ? ROLES : ROLES.filter(item => item.value !== "admin");
  const [users, setUsers] = useState([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState("analyst");
  const [siteIds, setSiteIds] = useState([]);
  const [allSites, setAllSites] = useState(false);
  const [teamQuery, setTeamQuery] = useState("");
  const [roleFilter, setRoleFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState("all");
  const [selectedSiteIds, setSelectedSiteIds] = useState([]);

  const loadUsers = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [response, siteResponse] = await Promise.all([
        apiFetch(`${API_BASE}/api/users`, { signal: AbortSignal.timeout(8000) }),
        apiFetch(`${API_BASE}/api/sites`, { signal: AbortSignal.timeout(8000) }),
      ]);
      const data = await readResponse(response);
      const siteData = await readResponse(siteResponse);
      setUsers(Array.isArray(data.users) ? data.users : []);
      setSiteIds(Array.isArray(siteData.site_ids) ? siteData.site_ids : []);
    } catch (loadError) {
      setError(loadError.message || "Could not load the user directory.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { loadUsers(); }, [loadUsers]);

  const enabledCount = users.filter(user => user.enabled).length;
  const roleCount = new Set(users.map(user => user.role)).size;
  const visibleUsers = users.filter(user => {
    const matchesQuery = !teamQuery.trim() || user.username.toLowerCase().includes(teamQuery.trim().toLowerCase());
    const matchesRole = roleFilter === "all" || user.role === roleFilter;
    const matchesStatus = statusFilter === "all" || (statusFilter === "enabled" ? user.enabled : !user.enabled);
    return matchesQuery && matchesRole && matchesStatus;
  });

  const createUser = async event => {
    event.preventDefault();
    if (saving) return;
    setSaving(true);
    setError("");
    setNotice("");
    try {
      const response = await apiFetch(`${API_BASE}/api/users`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username, password, role,
          all_sites: allSites,
          site_ids: allSites ? [] : selectedSiteIds,
        }),
        signal: AbortSignal.timeout(10000),
      });
      const data = await readResponse(response);
      setUsers(current => [...current, data.user].sort((a, b) => a.username.localeCompare(b.username)));
      setUsername("");
      setPassword("");
      setAllSites(false);
      setSelectedSiteIds([]);
      setNotice(`Created account for ${data.user.username}.`);
    } catch (createError) {
      setError(createError.message || "Could not create this account.");
    } finally {
      setSaving(false);
    }
  };

  const updateUser = async (user, updates) => {
    if (saving) return;
    setSaving(true);
    setError("");
    setNotice("");
    try {
      const response = await apiFetch(`${API_BASE}/api/users/${user.id}/update`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(updates),
        signal: AbortSignal.timeout(10000),
      });
      const data = await readResponse(response);
      setUsers(current => current.map(item => item.id === user.id ? data.user : item));
      setNotice(`Updated ${user.username}.`);
    } catch (updateError) {
      setError(updateError.message || "Could not update this account.");
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="wa-team-access" style={styles.panel}>
      <section style={styles.card}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, flexWrap: "wrap" }}>
          <div>
            <div style={{ fontSize: 16, fontWeight: 750 }}>Team access</div>
            <p style={{ ...styles.muted, margin: "5px 0 0" }}>Create named local accounts and assign least-privilege network roles.</p>
          </div>
          <button type="button" onClick={loadUsers} disabled={loading} style={styles.button}>Refresh directory</button>
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 15 }}>
          {[
            ["Owner", "Full workspace control"],
            ["Administrator", "Manage team and operations"],
            ["Network admin", "Manage agents, sites and reports"],
            ["Analyst", "Run diagnostics and review results"],
            ["Viewer", "Read-only access"],
          ].map(([name, description]) => (
            <div key={name} style={{ flex: "1 1 145px", minWidth: 130, border: "1px solid #29374d", borderRadius: 8, padding: 10, background: "#090c15" }}>
              <div style={{ color: "#ff8359", fontSize: 11, fontWeight: 750 }}>{name}</div>
              <div style={{ color: "#a8b6ca", fontSize: 10, marginTop: 4 }}>{description}</div>
            </div>
          ))}
        </div>
      </section>

      <section style={styles.card}>
        <div style={{ fontSize: 14, fontWeight: 700, marginBottom: 4 }}>Add a team member</div>
        <p style={{ ...styles.muted, margin: "0 0 14px" }}>Each person has their own username, password verifier and revocable session.</p>
        <form id="wa-team-create" onSubmit={createUser} style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit,minmax(150px,1fr))", gap: 10, alignItems: "end" }}>
          <label style={{ display: "grid", gap: 5, color: "#a8b6ca", fontSize: 11 }}>
            Username
            <input style={styles.input} value={username} onChange={event => setUsername(event.target.value)} minLength={3} maxLength={64} pattern="[A-Za-z0-9][A-Za-z0-9._-]{2,63}" autoComplete="off" required placeholder="e.g. alex.network"/>
          </label>
          <label style={{ display: "grid", gap: 5, color: "#a8b6ca", fontSize: 11 }}>
            Temporary password
            <input style={styles.input} value={password} onChange={event => setPassword(event.target.value)} minLength={12} maxLength={1024} autoComplete="new-password" type="password" required placeholder="At least 12 characters"/>
          </label>
          <label style={{ display: "grid", gap: 5, color: "#a8b6ca", fontSize: 11 }}>
            Role
            <select style={styles.input} value={role} onChange={event => setRole(event.target.value)}>
              {availableRoles.map(item => <option key={item.value} value={item.value}>{item.label}</option>)}
            </select>
          </label>
          <div style={{ display: "grid", gap: 7, gridColumn: "1 / -1", borderTop: "1px solid #29374d", paddingTop: 10 }}>
            <label style={{ display: "flex", alignItems: "center", gap: 8, color: "#cbd5e1", fontSize: 11 }}>
              <input type="checkbox" checked={allSites} onChange={event => {
                setAllSites(event.target.checked);
                if (event.target.checked) setSelectedSiteIds([]);
              }}/>
              Grant access to all sites
            </label>
            <label style={{ display: "grid", gap: 5, color: "#a8b6ca", fontSize: 11 }}>
              Assigned sites (new accounts have no site access until assigned)
              <select multiple size={Math.min(5, Math.max(2, siteIds.length))}
                value={selectedSiteIds} disabled={allSites || siteIds.length === 0}
                onChange={event => setSelectedSiteIds(Array.from(event.target.selectedOptions, option => option.value))}
                style={{ ...styles.input, minHeight: 76 }} aria-label="Sites assigned to the new user">
                {siteIds.map(siteId => <option key={siteId} value={siteId}>{siteId}</option>)}
              </select>
            </label>
            {siteIds.length === 0 ? <div style={styles.muted}>No sites are registered yet. Enrol a site agent or save a site snapshot first.</div> : null}
          </div>
          <button type="submit" disabled={saving} style={{ ...styles.button, opacity: saving ? .6 : 1 }}>Create account</button>
        </form>
      </section>

      <section style={styles.card}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, marginBottom: 12 }}>
          <div>
            <div style={{ fontSize: 14, fontWeight: 700 }}>User directory</div>
            <div style={styles.muted}>{users.length} account(s) · maximum 100 local users</div>
          </div>
          {loading ? <span style={styles.muted}>Loading…</span> : null}
        </div>
        <div className="wa-team-filters">
          <label className="wa-team-search">
            <Search size={14}/>
            <input type="search" value={teamQuery} onChange={event => setTeamQuery(event.target.value)} placeholder="Search people by username…" aria-label="Search team members"/>
          </label>
          <select aria-label="Filter team by role" value={roleFilter} onChange={event => setRoleFilter(event.target.value)}>
            <option value="all">All roles</option>
            {ROLES.map(item => <option key={item.value} value={item.value}>{item.label}</option>)}
            <option value="owner">Owner</option>
          </select>
          <select aria-label="Filter team by status" value={statusFilter} onChange={event => setStatusFilter(event.target.value)}>
            <option value="all">All statuses</option>
            <option value="enabled">Enabled</option>
            <option value="disabled">Disabled</option>
          </select>
        </div>
        {error ? <div role="alert" style={{ color: "#f87171", fontSize: 12, marginBottom: 10 }}>{error}</div> : null}
        {notice ? <div role="status" style={{ color: "#4ade80", fontSize: 12, marginBottom: 10 }}>{notice}</div> : null}
        <div className="wa-team-directory-stats"><div><strong>{users.length}</strong><span>Total accounts</span></div><div><strong>{enabledCount}</strong><span>Enabled</span></div><div><strong>{roleCount}</strong><span>Roles in use</span></div><div><strong>100</strong><span>Account capacity</span></div></div>
        <div style={{ display: "grid", gap: 8 }}>
          {visibleUsers.map(user => (
            <div key={user.id} className="wa-team-user-row" style={{ display: "grid", gridTemplateColumns: "minmax(110px,1fr) minmax(140px,1fr) auto", alignItems: "center", gap: 10, borderTop: "1px solid #29374d", padding: "11px 0" }}>
              <div className="wa-team-user-identity">
                <span className="wa-team-user-avatar">{user.username.slice(0, 2).toUpperCase()}</span>
                <div style={{ minWidth: 0 }}>
                  <div style={{ fontWeight: 650, fontSize: 12, overflowWrap: "anywhere" }}>{user.username}</div>
                  <div style={{ ...styles.muted, fontSize: 10 }}>{user.role === "owner" ? "Workspace owner · protected" : user.enabled ? "Enabled account" : "Disabled account"}</div>
                </div>
              </div>
              <div>
                {user.role === "owner" || (identity?.role !== "owner" && user.role === "admin") ? (
                  <span style={{ color: "#ff8359", fontSize: 11, fontWeight: 700 }}>
                    {user.role === "owner" ? "Owner" : "Administrator · owner-managed"}
                  </span>
                ) : (
                  <select aria-label={`Role for ${user.username}`} style={styles.input} value={user.role} disabled={saving || !user.enabled || (identity?.role !== "owner" && user.role === "admin")} onChange={event => updateUser(user, { role: event.target.value })}>
                    {availableRoles.map(item => <option key={item.value} value={item.value}>{item.label}</option>)}
                  </select>
                )}
              </div>
              {user.role !== "owner" ? (
                <div style={{ gridColumn: "1 / -1", display: "grid", gap: 7, borderTop: "1px solid #29374d", paddingTop: 9 }}>
                  <label style={{ display: "flex", alignItems: "center", gap: 8, color: "#cbd5e1", fontSize: 11 }}>
                    <input type="checkbox" checked={Boolean(user.all_sites)}
                      disabled={saving || !user.enabled || (identity?.role !== "owner" && user.role === "admin")}
                      onChange={event => updateUser(user, {
                        all_sites: event.target.checked,
                        site_ids: event.target.checked ? [] : (user.site_ids || []),
                      })}/>
                    All sites
                    <span style={styles.muted}>{user.all_sites ? "Unrestricted" : (user.site_ids || []).length + " assigned"}</span>
                  </label>
                  <label style={{ display: "grid", gap: 5, color: "#a8b6ca", fontSize: 10 }}>
                    Assigned sites
                    <select multiple size={Math.min(4, Math.max(2, siteIds.length))}
                      value={user.all_sites ? [] : (user.site_ids || [])}
                      disabled={saving || !user.enabled || user.all_sites || (identity?.role !== "owner" && user.role === "admin") || siteIds.length === 0}
                      onChange={event => updateUser(user, {
                        all_sites: false,
                        site_ids: Array.from(event.target.selectedOptions, option => option.value),
                      })}
                      style={{ ...styles.input, minHeight: 62 }}
                      aria-label={"Sites assigned to " + user.username}>
                      {[...new Set([...siteIds, ...(user.site_ids || [])])].sort().map(siteId =>
                        <option key={siteId} value={siteId}>{siteId}</option>
                      )}
                    </select>
                    <span style={styles.muted}>Hold Ctrl/Command to select multiple sites. Empty selection means no site access.</span>
                  </label>
                </div>
              ) : (
                <div style={{ gridColumn: "1 / -1", color: "#ff8359", fontSize: 10 }}>Workspace owner · all sites</div>
              )}
              <button type="button" disabled={saving || user.role === "owner" || (identity?.role !== "owner" && user.role === "admin")} onClick={() => updateUser(user, { enabled: !user.enabled })}
                style={{ ...styles.button, borderColor: user.enabled ? "#f2c36b" : "#56d6ae", color: user.enabled ? "#f2c36b" : "#56d6ae", background: "transparent", whiteSpace: "nowrap" }}>
                {user.enabled ? "Disable" : "Enable"}
              </button>
            </div>
          ))}
          {!loading && visibleUsers.length === 0 ? <div className="wa-team-empty">{users.length === 0 ? "No accounts found." : "No members match these filters."}</div> : null}
        </div>
      </section>
      <p style={{ ...styles.muted, margin: 0, lineHeight: 1.6 }}>Site assignments are enforced by the API. Existing accounts retain their previous all-site access until an owner narrows it. Local TOTP authenticator-app MFA is available under Account Security; OIDC/SAML SSO, WebAuthn and SCIM provisioning are not yet supported. Keep remote access behind a VPN and do not expose the local API directly to the public internet.</p>
    </div>
  );
}
