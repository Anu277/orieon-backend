"""Shared HTML chrome/wrapper + brand constants for transactional emails."""

LOGO_URL = "https://orieon.in/orieon-logo-black-200.png"
SITE_URL = "https://orieon.in"
COMPANY_ADDRESS = "Huzurabad, Karimnagar District, Telangana 505049, India"

_ACCENT = "#FF4D00"

_CSS = """
  body,table,td,a{-webkit-text-size-adjust:100%;-ms-text-size-adjust:100%;}
  table,td{mso-table-lspace:0pt;mso-table-rspace:0pt;}
  img{-ms-interpolation-mode:bicubic;border:0;outline:none;text-decoration:none;}
  body{margin:0!important;padding:0!important;width:100%!important;background-color:#ffffff;}
  @media only screen and (max-width:520px){
    .wrap{width:100%!important;max-width:100%!important;}
    .pad{padding:32px 24px!important;}
    .code{font-size:30px!important;letter-spacing:7px!important;}
    .title{font-size:24px!important;}
  }
"""


def _greeting(name: str) -> str:
    """Shared 'Hi {first},' / 'Hi there,' greeting line, used across templates."""
    first = name.split()[0] if name else ""
    return f"Hi {first}," if first else "Hi there,"


def _simple_base(title: str, body_html: str, footer_lines: list[str], footer_links: list[tuple[str, str]] | None = None) -> str:
    """One-column email shell: plain logo, body slot, multi-line footer.

    footer_lines: paragraphs shown above the link row, most specific first
    (why you got this, what to do, support line). Each becomes its own <p>.
    footer_links: (label, path) pairs appended after the standard "orieon.in"
    link; path is joined onto SITE_URL. Defaults to Privacy/Terms/Help.
    """
    links = footer_links if footer_links is not None else [
        ("Privacy", "/privacy"), ("Terms", "/terms"), ("Help", "/help"),
    ]
    link_row = f'<a href="{SITE_URL}" style="color:#888888;text-decoration:underline;font-weight:600;">orieon.in</a>'
    for label, path in links:
        link_row += f'\n              <span style="color:#dddddd;">&nbsp;&middot;&nbsp;</span><a href="{SITE_URL}{path}" style="color:#888888;text-decoration:underline;">{label}</a>'

    footer_paras = "".join(
        f'<p style="margin:0 0 {"16px" if i < len(footer_lines) - 1 else "16px"};font-family:Arial,Helvetica,sans-serif;font-size:11px;color:{"#999999" if "hello@orieon.in" in line else "#bbbbbb"};line-height:1.7;">{line}</p>\n              '
        for i, line in enumerate(footer_lines)
    )

    return f"""<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
<head>
  <meta http-equiv="Content-Type" content="text/html; charset=UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{title}</title>
  <style type="text/css">{_CSS}</style>
</head>
<body style="margin:0;padding:0;background-color:#ffffff;">
<table role="presentation" cellspacing="0" cellpadding="0" border="0" width="100%" style="background-color:#ffffff;">
  <tr><td align="center">
    <table role="presentation" class="wrap" cellspacing="0" cellpadding="0" border="0" width="100%" style="max-width:480px;">
      <tr><td class="pad" style="padding:40px 40px 32px;">

        <table role="presentation" cellspacing="0" cellpadding="0" border="0"><tr>
          <td><img src="{LOGO_URL}" alt="Orieon" width="36" height="36" style="display:block;" /></td>
          <td style="padding-left:10px;vertical-align:middle;">
            <p style="margin:0;font-family:Arial,Helvetica,sans-serif;font-size:15px;font-weight:600;color:#1a1a1a;line-height:1;">Orieon</p>
            <p style="margin:2px 0 0;font-family:Arial,Helvetica,sans-serif;font-size:11px;color:#aaaaaa;">Offline AI Video Player</p>
          </td>
        </tr></table>

        <div style="height:40px;line-height:40px;font-size:0;">&nbsp;</div>

        {body_html}

        <table role="presentation" cellspacing="0" cellpadding="0" border="0" width="100%" style="margin-top:44px;border-top:1px solid #f0f0f0;">
          <tr><td style="padding-top:20px;">
              {footer_paras}
              <p style="margin:0 0 16px;font-family:Arial,Helvetica,sans-serif;font-size:11px;">
              {link_row}
              </p>
              <p style="margin:0;font-family:Arial,Helvetica,sans-serif;font-size:10px;color:#cccccc;line-height:1.7;">
                Orieon &middot; Operated by Anurag Bheemani (individual, not yet a registered company)<br />
                {COMPANY_ADDRESS}<br />
                &copy; 2026 Orieon. All rights reserved.
              </p>
          </td></tr>
        </table>

      </td></tr>
    </table>
  </td></tr>
</table>
</body>
</html>"""
