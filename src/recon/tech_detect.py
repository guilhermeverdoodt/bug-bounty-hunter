"""Technology detection via HTTP headers, cookies, and response patterns."""
from __future__ import annotations

import re
from ..utils.http_client import HttpClient
from ..utils.logger import log
from ..models.target import TechInfo

logger = log("recon.tech")

# Common tech fingerprints: (header/pattern, tech_name, category)
HEADER_SIGNATURES: list[tuple[str, str, str, str]] = [
    # (header_name, pattern, tech_name, category)
    ("server", r"nginx", "Nginx", "web-server"),
    ("server", r"apache", "Apache", "web-server"),
    ("server", r"cloudflare", "Cloudflare", "cdn"),
    ("server", r"AmazonS3", "Amazon S3", "storage"),
    ("server", r"Microsoft-IIS", "IIS", "web-server"),
    ("server", r"gunicorn", "Gunicorn", "web-server"),
    ("x-powered-by", r"PHP", "PHP", "language"),
    ("x-powered-by", r"ASP\.NET", "ASP.NET", "framework"),
    ("x-powered-by", r"Express", "Express.js", "framework"),
    ("x-powered-by", r"Next\.js", "Next.js", "framework"),
    ("x-powered-by", r"Servlet", "Java Servlet", "framework"),
    ("x-generator", r"WordPress", "WordPress", "cms"),
    ("x-generator", r"Drupal", "Drupal", "cms"),
    ("x-drupal-cache", r".*", "Drupal", "cms"),
    ("x-varnish", r".*", "Varnish", "cache"),
    ("x-cache", r".*cloudfront.*", "CloudFront", "cdn"),
    ("cf-ray", r".*", "Cloudflare", "cdn"),
    ("x-amz-", r".*", "AWS", "cloud"),
    ("x-azure-ref", r".*", "Azure", "cloud"),
    ("x-goog-", r".*", "Google Cloud", "cloud"),
    ("via", r".*vegur.*", "Heroku", "hosting"),
    ("x-vercel-id", r".*", "Vercel", "hosting"),
    ("x-netlify", r".*", "Netlify", "hosting"),
]

BODY_SIGNATURES: list[tuple[str, str, str]] = [
    (r'wp-content|wp-includes', "WordPress", "cms"),
    (r'sites/default/files|drupal', "Drupal", "cms"),
    (r'Joomla!', "Joomla", "cms"),
    (r'shopify\.com|Shopify\.theme', "Shopify", "ecommerce"),
    (r'cdn\.shopify\.com', "Shopify", "ecommerce"),
    (r'__next|_next/static', "Next.js", "framework"),
    (r'__nuxt|_nuxt/', "Nuxt.js", "framework"),
    (r'ng-version|angular', "Angular", "framework"),
    (r'react|__REACT', "React", "framework"),
    (r'vue\.js|__vue', "Vue.js", "framework"),
    (r'laravel|csrf-token.*Laravel', "Laravel", "framework"),
    (r'django|csrfmiddlewaretoken', "Django", "framework"),
    (r'rails|csrf-token.*authenticity', "Ruby on Rails", "framework"),
    (r'spring|jsessionid', "Spring", "framework"),
    (r'strapi', "Strapi", "cms"),
    (r'graphql|__schema', "GraphQL", "api"),
    (r'swagger|openapi', "Swagger/OpenAPI", "api"),
]

COOKIE_SIGNATURES: list[tuple[str, str, str]] = [
    (r'PHPSESSID', "PHP", "language"),
    (r'JSESSIONID', "Java", "language"),
    (r'ASP\.NET_SessionId', "ASP.NET", "framework"),
    (r'laravel_session', "Laravel", "framework"),
    (r'_rails_session', "Ruby on Rails", "framework"),
    (r'connect\.sid', "Express.js", "framework"),
    (r'wp-settings', "WordPress", "cms"),
]


class TechDetector:
    def __init__(self, http: HttpClient | None = None):
        self.http = http or HttpClient()

    async def detect(self, url: str) -> list[TechInfo]:
        """Detect technologies from HTTP response."""
        if not url.startswith("http"):
            url = f"https://{url}"

        techs: dict[str, TechInfo] = {}

        try:
            resp = await self.http.get(url)

            # Check headers
            for header_name, pattern, tech_name, category in HEADER_SIGNATURES:
                for key, value in resp.headers.items():
                    if key.lower().startswith(header_name.lower()):
                        if re.search(pattern, value, re.I):
                            version = self._extract_version(value)
                            techs[tech_name] = TechInfo(
                                name=tech_name, version=version, category=category, confidence=0.9,
                            )

            # Check body
            body = resp.text[:50000]  # First 50KB
            for pattern, tech_name, category in BODY_SIGNATURES:
                if re.search(pattern, body, re.I):
                    if tech_name not in techs:
                        techs[tech_name] = TechInfo(name=tech_name, category=category, confidence=0.7)

            # Check cookies
            cookies_str = resp.headers.get("set-cookie", "")
            for pattern, tech_name, category in COOKIE_SIGNATURES:
                if re.search(pattern, cookies_str, re.I):
                    if tech_name not in techs:
                        techs[tech_name] = TechInfo(name=tech_name, category=category, confidence=0.8)

            logger.info(f"Detected {len(techs)} technologies on {url}")
        except Exception as e:
            logger.debug(f"Tech detection failed for {url}: {e}")

        return list(techs.values())

    @staticmethod
    def _extract_version(header_value: str) -> str:
        match = re.search(r'[\d]+\.[\d]+(?:\.[\d]+)?', header_value)
        return match.group(0) if match else ""
