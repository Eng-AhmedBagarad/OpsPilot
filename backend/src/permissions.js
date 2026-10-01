'use strict';
const ROLE_PERMISSIONS = Object.freeze({
  owner: new Set(['*']),
  admin: new Set(['org:read','org:update','users:read','users:manage','devices:read','devices:manage','alerts:read','alerts:manage','incidents:read','incidents:manage','operations:read','operations:propose','approvals:decide','policies:manage','notifications:manage','audit:read']),
  operator: new Set(['org:read','users:read','devices:read','devices:manage','alerts:read','alerts:manage','incidents:read','incidents:manage','operations:read','operations:propose']),
  viewer: new Set(['org:read','devices:read','alerts:read','incidents:read','operations:read','audit:read']),
});
function can(role, permission) { const permissions = ROLE_PERMISSIONS[role]; return !!permissions && (permissions.has('*') || permissions.has(permission)); }
function requirePermission(req, permission) {
  if (!can(req.auth.role, permission)) {
    const error = new Error('Permission denied.'); error.status = 403; error.code = 'FORBIDDEN'; throw error;
  }
}
module.exports = { ROLE_PERMISSIONS, can, requirePermission };
