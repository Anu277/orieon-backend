"""Shared HTML chrome/wrapper + brand constants for transactional emails."""

LOGO_URL = "https://orieon.in/logo.png"
SITE_URL = "https://orieon.in"

_BRAND  = "#FF4D00"
_RED    = "#dc2626"
_RED_L  = "#fee2e2"
_GREEN  = "#16a34a"
_GREEN_L = "#dcfce7"


_CSS = """
  body,table,td,a{-webkit-text-size-adjust:100%;-ms-text-size-adjust:100%;}
  table,td{mso-table-lspace:0pt;mso-table-rspace:0pt;}
  img{-ms-interpolation-mode:bicubic;border:0;outline:none;text-decoration:none;}
  body{margin:0!important;padding:0!important;width:100%!important;background-color:#f2f2f2;}
  @media only screen and (max-width:600px){
    .email-container{width:100%!important;max-width:100%!important;}
    .mob-pad{padding:20px 16px!important;}
    .mob-body{padding:20px 16px!important;}
    .mob-footer{padding:16px!important;}
    .h1{font-size:24px!important;line-height:1.3!important;}
    .amount{font-size:20px!important;}
    .col-left,.col-right{display:block!important;width:100%!important;padding:20px 16px!important;border-left:none!important;border-bottom:1px solid #f0f0f0!important;box-sizing:border-box!important;}
    .feat-td{display:block!important;width:100%!important;box-sizing:border-box!important;}
    .mob-btn{width:100%!important;text-align:center!important;box-sizing:border-box!important;}
    .mob-code{font-size:28px!important;letter-spacing:6px!important;}
    .mob-hide{display:none!important;}
  }
"""

def _greeting(name: str) -> str:
    """Shared 'Hi {first},' / 'Hi there,' greeting line, used across templates."""
    first = name.split()[0] if name else ""
    return f"Hi {first}," if first else "Hi there,"

def _link(url: str, text: str, color: str = "#f05a22") -> str:
    """Gmail-safe link — wraps text in span so Gmail can't override the color."""
    return f'<a href="{url}" style="color:{color};text-decoration:none;"><span style="color:{color};text-decoration:none;">{text}</span></a>'

def _base(title: str, left_html: str, right_html: str, footer_note: str = "") -> str:
    note = footer_note or "&#128274; Didn't request this? You can safely ignore this email."

    if right_html:
        body = f"""
      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse;">
        <tr>
          <td class="col-left" style="width:54%;padding:32px 24px 32px 40px;vertical-align:top;">{left_html}</td>
          <td class="col-right" style="width:46%;padding:32px 28px 32px 24px;vertical-align:top;border-left:1px solid #f0f0f0;">{right_html}</td>
        </tr>
      </table>"""
    else:
        body = f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td class="mob-body" style="padding:28px 32px;">{left_html}</td></tr></table>'

    return f"""<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
<head>
  <meta http-equiv="Content-Type" content="text/html; charset=UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{title}</title>
  <style type="text/css">{_CSS}</style>
</head>
<body style="margin:0;padding:0;background-color:#f2f2f2;">
<table role="presentation" cellspacing="0" cellpadding="0" border="0" width="100%" style="background-color:#f2f2f2;">
  <tr><td align="center" style="padding:40px 16px;">
    <table role="presentation" class="email-container" cellspacing="0" cellpadding="0" border="0" width="100%" style="max-width:600px;background-color:#ffffff;border-radius:6px;border:1px solid #e4e4e4;">

      <!-- STRIPE -->
      <tr><td style="height:4px;background-color:#f05a22;border-radius:6px 6px 0 0;font-size:0;line-height:0;">&nbsp;</td></tr>

      <!-- HEADER -->
      <tr><td class="mob-pad" align="center" style="padding:28px 32px 20px;border-bottom:1px solid #eeeeee;">
        <table role="presentation" cellspacing="0" cellpadding="0" border="0" align="center"><tr>
          <td align="center" style="background-color:#000000;padding:5px;border-radius:30px;">
            <img src="{LOGO_URL}" alt="Orieon" width="52" height="52" style="display:block;border:0;outline:none;text-decoration:none;border-radius:25px;" />
          </td>
        </tr></table>
        <p style="margin:10px 0 2px;font-family:Georgia,'Times New Roman',Times,serif;font-size:20px;color:#1a1a1a;">Orieon</p>
        <p style="margin:0;font-family:'Courier New',Courier,monospace;font-size:10px;color:#aaaaaa;letter-spacing:0.16em;text-transform:uppercase;">Offline AI Video Player</p>
      </td></tr>

      <!-- BODY -->
      <tr><td>{body}</td></tr>

      <!-- FOOTER -->
      <tr><td class="mob-footer" style="padding:16px 32px 24px;background-color:#fafafa;border-top:1px solid #eeeeee;border-radius:0 0 6px 6px;">
        <p style="margin:0 0 10px;font-family:Arial,Helvetica,sans-serif;font-size:11px;color:#aaaaaa;line-height:1.7;">{note}</p>
        <p style="margin:0;font-family:Arial,Helvetica,sans-serif;font-size:11px;color:#cccccc;line-height:2;">
          {_link(SITE_URL, "orieon.in", "#f05a22")}
          &nbsp;&middot;&nbsp;{_link(SITE_URL+"/privacy", "Privacy Policy", "#cccccc")}
          &nbsp;&middot;&nbsp;{_link(SITE_URL+"/terms", "Terms", "#cccccc")}
          &nbsp;&middot;&nbsp;{_link(SITE_URL+"/help", "Help Center", "#cccccc")}
                  </p>
      </td></tr>

    </table>
  </td></tr>
</table>
</body>
</html>"""
