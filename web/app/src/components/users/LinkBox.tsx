import { QRCodeCanvas } from 'qrcode.react';
import { Tooltip } from '@hy2scale/ui';

/** A link to copy: click copies it, hover shows its QR code. */
export function LinkBox({ url, onCopy }: { url: string; onCopy: (url: string) => void }) {
  const long = url.length > 400; // an access link
  return (
    <Tooltip content={<QRCodeCanvas value={url} size={long ? 340 : 220} bgColor="#ffffff" fgColor="#000000" level={long ? 'L' : 'M'} includeMargin />}>
      <div className="hy-link-box" onClick={() => onCopy(url)}>{url}</div>
    </Tooltip>
  );
}
