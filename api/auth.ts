import { AuthorizationCode } from "simple-oauth2";
import { IncomingMessage, ServerResponse } from "http";

export default async (req: IncomingMessage, res: ServerResponse) => {
  const url = new URL(`https://${req.headers.host}${req.url}`);
  const code = url.searchParams.get("code");

  if (!code) {
    res.writeHead(400, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "Missing code parameter" }));
    return;
  }

  const client = new AuthorizationCode({
    client: {
      id: process.env.OAUTH_CLIENT_ID!,
      secret: process.env.OAUTH_CLIENT_SECRET!,
    },
    auth: {
      tokenHost: "https://github.com",
      tokenPath: "/login/oauth/access_token",
      authorizePath: "/login/oauth/authorize",
    },
  });

  try {
    const tokenParams = {
      code,
      redirect_uri: process.env.OAUTH_REDIRECT_URI!,
    };

    const accessToken = await client.getToken(tokenParams);
    const token = accessToken.token["access_token"];

    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ token }));
  } catch (error) {
    res.writeHead(500, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "Token exchange failed", details: error }));
  }
};
