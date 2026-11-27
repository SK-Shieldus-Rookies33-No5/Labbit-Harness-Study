export interface CurrentUser {
  id: string;
  name: string;
  username: string;
  email: string;
  avatar: string;
  role: string;
}

export const auth = {
  getToken(): string | null {
    return null;
  },

  clearToken(): void {
    // Local mode creates no session credentials.
  },

  getCurrentUser(): CurrentUser {
    return { id: "local", name: "ARTEX Local", username: "local", email: "", avatar: "", role: "local" };
  },
};
