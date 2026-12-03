
export async function onRequest(context) {
    const request = context.request;

    // Get the visitor's IP address from Cloudflare.
    const ip = request.headers.get("CF-Connecting-IP");

    // If Cloudflare cannot provide an IP, allow the request.
    if (!ip) {
        return context.next();
    }

    try {
        // Create a private cache key for this IP.
        const hashBuffer = await crypto.subtle.digest(
            "SHA-256",
            new TextEncoder().encode(ip)
        );

        const hash = Array.from(new Uint8Array(hashBuffer))
            .map(b => b.toString(16).padStart(2, "0"))
            .join("");

        const cacheKey = new Request(
            new URL("/__talkverse_ip_check/" + hash, request.url)
        );

        const cache = caches.default;
        let result = await cache.match(cacheKey);

        // Only contact the detection service if there is no cached result.
        if (!result) {
            const controller = new AbortController();
            const timeout = setTimeout(() => controller.abort(), 8000);

            let response;

            try {
                response = await fetch(
                    "https://iplogs.com/v1/check",
                    {
                        method: "POST",
                        headers: {
                            "Content-Type": "application/json"
                        },
                        body: JSON.stringify({ ip }),
                        signal: controller.signal
                    }
                );
            } finally {
                clearTimeout(timeout);
            }

            // If the detection service fails, allow the request temporarily.
            if (!response || !response.ok) {
                return context.next();
            }

            const data = await response.json();

            const blocked =
                data.is_vpn === true ||
                data.is_proxy === true ||
                data.is_tor === true ||
                data.is_relay === true;

            result = new Response(
                JSON.stringify({ blocked }),
                {
                    headers: {
                        "Content-Type": "application/json",
                        "Cache-Control": "public, max-age=1800"
                    }
                }
            );

            await cache.put(cacheKey, result.clone());
        }

        const verdict = await result.json();

        if (verdict.blocked) {
            return new Response(
                `<!DOCTYPE html>
                <html>
                <head>
                    <meta charset="UTF-8">
                    <meta name="viewport" content="width=device-width, initial-scale=1">
                    <title>Connection restricted | TALKVERSE</title>
                    <style>
                        body {
                            background: #080e1b;
                            color: white;
                            font-family: Arial, sans-serif;
                            text-align: center;
                            padding: 60px 20px;
                        }
                        .box {
                            max-width: 500px;
                            margin: auto;
                            background: #111c30;
                            padding: 30px;
                            border-radius: 15px;
                        }
                    </style>
                </head>
                <body>
                    <div class="box">
                        <h1>TALKVERSE</h1>
                        <h2>Connection restricted</h2>
                        <p>
                            Our connection check detected a VPN,
                            proxy, Tor connection or privacy relay.
                        </p>
                        <p>
                            Please use a connection that does not
                            use these services and try again.
                        </p>
                    </div>
                </body>
                </html>`,
                {
                    status: 403,
                    headers: {
                        "Content-Type": "text/html; charset=UTF-8"
                    }
                }
            );
        }

        return context.next();

    } catch (error) {
        // Fail open if the check encounters an unexpected error.
        return context.next();
    }
}
