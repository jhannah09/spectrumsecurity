// Verify token/application pairing before opening a Gateway session.
export async function verifyApplicationIdentity(config, fetcher = fetch) {
  const response = await fetcher('https://discord.com/api/v10/oauth2/applications/@me',{
    headers:{Authorization:`Bot ${config.token}`},signal:AbortSignal.timeout(8000)
  });
  if (!response.ok) throw new Error(`Discord application identity check failed (HTTP ${response.status})`);
  const application = await response.json();
  if (application.id !== config.applicationId) throw new Error('Discord token does not belong to DISCORD_APPLICATION_ID');
  return application.id;
}
