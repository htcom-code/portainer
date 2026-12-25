/** What the consent page shows about the authorization request of an MCP client */
export interface ConsentRequest {
  ClientID: string;
  ClientName: string;
  /** registered: by an administrator; document: the client describes itself at the address ClientID */
  ClientKind: 'registered' | 'document';
  /** Where the browser is sent after the decision */
  RedirectHost: string;
  /** This request returns to an address on this computer: any program on it can present itself as this client */
  LoopbackOnly: boolean;
  WriteRequested: boolean;
  /** The MCP settings allow changes */
  WriteAvailable: boolean;
  /** The MCP endpoint the access is for */
  Resource: string;
  ExpiresAt: number;
  /** The user the application would act for */
  Username: string;
}

export interface ConsentDecision {
  request: string;
  approve: boolean;
  write: boolean;
}

/** An application that was given access to the MCP endpoint with OAuth */
export interface ConnectedApplication {
  Id: number;
  UserID: number;
  Username: string;
  ClientID: string;
  ClientName: string;
  RedirectHost: string;
  Write: boolean;
  CreatedAt: number;
  LastUsedAt: number;
  ExpiresAt: number;
}
