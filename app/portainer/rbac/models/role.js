export function RoleViewModel(id, name, description, authorizations) {
  this.ID = id;
  this.Name = name;
  this.Description = description;
  this.Authorizations = authorizations;
}

// The IDs of pkg/authorization/enforced.go
export const RoleTypes = Object.freeze({
  STANDARD: 3,
  READ_ONLY: 101,
});

const FIRST_ENFORCED_ROLE_ID = 100;

const roleNames = {
  [RoleTypes.STANDARD]: 'Standard user',
  [RoleTypes.READ_ONLY]: 'Read-only user',
};

/**
 * The role that the server enforces for the role ID of an access policy: the IDs below 100
 * never limited anybody, and an unknown ID above is treated as read-only.
 */
export function enforcedRole(roleId) {
  const id = (roleId || 0) < FIRST_ENFORCED_ROLE_ID ? RoleTypes.STANDARD : RoleTypes.READ_ONLY;

  return { Id: id, Name: roleNames[id] };
}
