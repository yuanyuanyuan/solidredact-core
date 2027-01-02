/**
 * Zero-DOM, zero-network image metadata scanner (JPEG/PNG/WebP/Acropalypse),
 * alpha-aware Gamma 0.35 highlighter X-Ray, and opaque #000000 verifier.
 * License: AGPL-3.0-or-later
 */
const ERODE_R=4,DARK_L=85,TRANS_L=185,GAMMA=0.35,TILE_MIN=72,TILE_SZ=48,TILE_STEP=24;
const r16BE=(b,o)=>((b[o]<<8)|b[o+1])>>>0;
const r32BE=(b,o)=>(b[o]*16777216+((b[o+1]<<16)|(b[o+2]<<8)|b[o+3]))>>>0;
const r32LE=(b,o)=>(b[o]|(b[o+1]<<8)|(b[o+2]<<16)|(b[o+3]*16777216))>>>0;
function rAsc(b,s,n){let o='',e=Math.min(b.length,s+n);for(let i=s;i<e;i++)o+=String.fromCharCode(b[i]);return o;}
function rSafe(b,s,n){
  let o='',e=Math.min(b.length,s+n);
  for(let i=s;i<e;i++){const c=b[i];if(!c)break;o+=(c>=32&&c<=126)?String.fromCharCode(c):' ';}
  return o.replace(/\s+/g,' ').trim();
}
function findBytes(h,nd,from=0){
  const lim=h.length-nd.length;
  for(let i=from;i<=lim;i++){let ok=1;for(let j=0;j<nd.length;j++)if(h[i+j]!==nd[j]){ok=0;break;}if(ok)return i;}
  return -1;
}
function hasGps(p){
  if(p.length<14)return false;
  const t=6,le=p[t]===0x49&&p[t+1]===0x49,be=p[t]===0x4d&&p[t+1]===0x4d;
  if(!le&&!be)return false;
  const g16=o=>le?(p[o]|(p[o+1]<<8)):((p[o]<<8)|p[o+1]);
  const g32=o=>le?r32LE(p,o):r32BE(p,o);
  const ifd=t+g32(t+4);if(ifd+2>p.length)return false;
  const cnt=Math.min(g16(ifd),256);
  for(let i=0;i<cnt;i++){const o=ifd+2+i*12;if(o+12>p.length)break;if(g16(o)===0x8825)return true;}
  return false;
}
const addThumb=(f,id,m,off,len,s)=>f.push({id,category:'Embedded Thumbnail',markerOrChunk:m,severity:'high',offset:off,length:len,summary:s});
function scanJpeg(bytes,findings){
  let off=2,eoi=-1,thumb=false,pend=-1;
  while(off<bytes.length||pend>=0){
    let mk,ms=off;
    if(pend>=0){mk=pend;pend=-1;ms=off-2;}
    else{if(bytes[off]!==0xff)break;while(off<bytes.length&&bytes[off]===0xff)off++;if(off>=bytes.length)break;mk=bytes[off++];}
    if(mk===0||mk===1||(mk>=0xd0&&mk<=0xd8))continue;
    if(mk===0xd9){eoi=off;break;}
    if(off+2>bytes.length)break;
    const len=r16BE(bytes,off);if(len<2)break;
    const ps=off+2,pe=Math.min(bytes.length,off+len),pay=bytes.subarray(ps,pe);
    if(mk===0xda){
      off=pe;
      while(off<bytes.length){
        if(bytes[off]!==0xff){off++;continue;}
        while(off<bytes.length&&bytes[off]===0xff)off++;
        if(off>=bytes.length)break;
        const sm=bytes[off++];if(sm===0||(sm>=0xd0&&sm<=0xd7))continue;
        if(sm===0xd9){eoi=off;break;}pend=sm;break;
      }
      if(eoi>=0)break;continue;
    }
    if(mk===0xe1){
      const exif=rAsc(pay,0,6)==='Exif\0\0',xmp=rAsc(pay,0,29).includes('/xap/1.0/')||rAsc(pay,0,34).includes('/xmp/extension/');
      const gps=exif&&(hasGps(pay)||findBytes(pay,[0x47,0x50,0x53],6)>=0),ti=findBytes(pay,[0xff,0xd8,0xff],6);
      if(exif)findings.push({id:`jpeg_exif_${ms}`,category:gps?'EXIF + GPS':'EXIF',markerOrChunk:'APP1 (FF E1)',severity:'high',offset:ms,length:len+2,summary:gps?'EXIF with GPS tags detected.':'EXIF metadata segment detected.'});
      else if(xmp)findings.push({id:`jpeg_xmp_${ms}`,category:'XMP',markerOrChunk:'APP1 (FF E1)',severity:'high',offset:ms,length:len+2,summary:'XMP editing history metadata detected.'});
      else findings.push({id:`jpeg_app1_${ms}`,category:'APP1 Metadata',markerOrChunk:'APP1 (FF E1)',severity:'medium',offset:ms,length:len+2,summary:'APP1 metadata segment detected.'});
      if(ti>=0){thumb=true;addThumb(findings,`jpeg_thumb_${ps+ti}`,'APP1 -> FF D8 FF',ps+ti,pay.length-ti,'Embedded unredacted JPEG thumbnail inside EXIF.');}
    }else if(mk===0xe2){
      const mpf=rAsc(pay,0,4)==='MPF\0',icc=rAsc(pay,0,12)==='ICC_PROFILE\0';
      findings.push({id:`jpeg_app2_${ms}`,category:mpf?'MPF Secondary Image':(icc?'ICC Profile':'APP2 Metadata'),markerOrChunk:'APP2 (FF E2)',severity:mpf?'high':'low',offset:ms,length:len+2,summary:mpf?'APP2 MPF secondary image container detected.':'APP2 segment detected.'});
    }else if(mk===0xed){
      if(findBytes(pay,[0xff,0xd8,0xff],0)>=0)thumb=true;
      findings.push({id:`jpeg_iptc_${ms}`,category:'IPTC / Photoshop',markerOrChunk:'APP13 (FF ED)',severity:'high',offset:ms,length:len+2,summary:'IPTC/Photoshop resource block detected.'});
    }else if(mk===0xeb){
      findings.push({id:`jpeg_c2pa_${ms}`,category:'C2PA / JUMBF',markerOrChunk:'APP11 (FF EB)',severity:'medium',offset:ms,length:len+2,summary:'C2PA/JUMBF content credentials detected.'});
    }else if(mk===0xfe){
      const pv=rSafe(pay,0,48);
      findings.push({id:`jpeg_com_${ms}`,category:'JPEG Comment',markerOrChunk:'COM (FF FE)',severity:'medium',offset:ms,length:len+2,summary:pv?`COM comment (${pv.length} chars).`:'COM comment segment.'});
    }
    off=pe;
  }
  const trailingBytes=(eoi>0&&eoi<bytes.length)?bytes.length-eoi:0;
  if(trailingBytes>0)findings.push({id:'jpeg_trailing_eoi',category:'Trailing Data After EOI',markerOrChunk:'Post-FF D9',severity:'high',offset:eoi,length:trailingBytes,summary:`Acropalypse / trailing payload: ${trailingBytes} bytes after EOI.`});
  return{trailingBytes,hasEmbeddedThumbnail:thumb};
}
function scanPng(bytes,findings){
  let off=8,iend=false;
  while(off+12<=bytes.length){
    const len=r32BE(bytes,off),t=rAsc(bytes,off+4,4),nx=off+12+len;
    if(nx>bytes.length)break;
    if(t==='eXIf')findings.push({id:`png_exif_${off}`,category:'PNG EXIF',markerOrChunk:'eXIf',severity:'high',offset:off,length:len+12,summary:'PNG eXIf metadata chunk.'});
    else if(t==='iCCP')findings.push({id:`png_iccp_${off}`,category:'ICC Profile',markerOrChunk:'iCCP',severity:'low',offset:off,length:len+12,summary:'PNG iCCP color profile chunk.'});
    else if(t==='tEXt'||t==='iTXt'||t==='zTXt')findings.push({id:`png_text_${off}`,category:`PNG ${t}`,markerOrChunk:t,severity:'medium',offset:off,length:len+12,summary:`PNG ${t} text metadata chunk.`});
    else if(t==='tIME')findings.push({id:`png_time_${off}`,category:'PNG Timestamp',markerOrChunk:'tIME',severity:'medium',offset:off,length:len+12,summary:'PNG tIME modification timestamp.'});
    else if(t.toLowerCase()==='c2pa'||t.toLowerCase()==='cabx')findings.push({id:`png_c2pa_${off}`,category:'C2PA / JUMBF',markerOrChunk:t,severity:'medium',offset:off,length:len+12,summary:`PNG ${t} chunk.`});
    off=nx;if(t==='IEND'){iend=true;break;}
  }
  const trailingBytes=(iend&&off<bytes.length)?bytes.length-off:0;
  if(trailingBytes>0)findings.push({id:'png_acropalypse_iend',category:'Acropalypse (Post-IEND)',markerOrChunk:'Post-IEND',severity:'high',offset:off,length:trailingBytes,summary:`CVE-2023-21036 residual: ${trailingBytes} bytes after PNG IEND.`});
  return{trailingBytes,hasEmbeddedThumbnail:false};
}
function scanWebp(bytes,findings){
  const riffEnd=8+r32LE(bytes,4),lim=Math.min(bytes.length,riffEnd);
  let off=12,thumb=false;
  while(off+8<=lim){
    const id=rAsc(bytes,off,4),sz=r32LE(bytes,off+4),pe=Math.min(lim,off+8+sz);
    if(id==='EXIF'||id==='XMP '){
      findings.push({id:`webp_${id.trim()}_${off}`,category:`WebP ${id.trim()}`,markerOrChunk:id,severity:'high',offset:off,length:sz+8,summary:`WebP ${id.trim()} metadata chunk.`});
      if(id==='EXIF'){
        const ti=findBytes(bytes.subarray(off+8,pe),[0xff,0xd8,0xff],0);
        if(ti>=0){thumb=true;addThumb(findings,`webp_thumb_${off+8+ti}`,'EXIF -> FF D8 FF',off+8+ti,pe-(off+8+ti),'Embedded JPEG thumbnail inside WebP EXIF.');}
      }
    }else if(id==='ICCP')findings.push({id:`webp_iccp_${off}`,category:'ICC Profile',markerOrChunk:'ICCP',severity:'low',offset:off,length:sz+8,summary:'WebP ICC profile.'});
    off+=8+sz+(sz&1);
  }
  const trailingBytes=(riffEnd>=12&&riffEnd<bytes.length)?bytes.length-riffEnd:0;
  if(trailingBytes>0)findings.push({id:'webp_trailing_riff',category:'Trailing Data After RIFF',markerOrChunk:'Post-RIFF',severity:'high',offset:riffEnd,length:trailingBytes,summary:`Acropalypse / trailing payload: ${trailingBytes} bytes after RIFF.`});
  return{trailingBytes,hasEmbeddedThumbnail:thumb};
}
export function scanImageMetadataCore(inputBytes){
  const bytes=inputBytes instanceof Uint8Array?inputBytes:new Uint8Array(inputBytes),findings=[];
  let format='unknown',extra={trailingBytes:0,hasEmbeddedThumbnail:false};
  if(bytes.length>=2&&bytes[0]===0xff&&bytes[1]===0xd8){format='jpeg';extra=scanJpeg(bytes,findings);}
  else if(bytes.length>=8&&bytes[0]===0x89&&bytes[1]===0x50&&bytes[2]===0x4e&&bytes[3]===0x47){format='png';extra=scanPng(bytes,findings);}
  else if(bytes.length>=12&&rAsc(bytes,0,4)==='RIFF'&&rAsc(bytes,8,4)==='WEBP'){format='webp';extra=scanWebp(bytes,findings);}
  return{format,byteLength:bytes.length,hasMetadata:findings.length>0,hasPrivacyLeak:findings.some(f=>f.severity==='high'||f.severity==='medium'),hasAcropalypseTrailing:extra.trailingBytes>0,trailingBytes:extra.trailingBytes,hasEmbeddedThumbnail:extra.hasEmbeddedThumbnail,findings};
}
function erodeMask(mask,w,h,r){
  const n=w*h,win=r*2+1;if(w<win||h<win)return new Uint8Array(n);
  const hz=new Uint8Array(n);
  for(let y=0;y<h;y++){
    const rb=y*w;let z=0;for(let x=0;x<win;x++)if(!mask[rb+x])z++;
    if(!z)hz[rb+r]=1;
    for(let x=r+1;x<w-r;x++){if(!mask[rb+x-r-1])z--;if(!mask[rb+x+r])z++;if(!z)hz[rb+x]=1;}
  }
  const out=new Uint8Array(n);
  for(let x=r;x<w-r;x++){
    let vz=0;for(let y=0;y<win;y++)if(!hz[y*w+x])vz++;
    if(!vz)out[r*w+x]=1;
    for(let y=r+1;y<h-r;y++){if(!hz[(y-r-1)*w+x])vz--;if(!hz[(y+r)*w+x])vz++;if(!vz)out[y*w+x]=1;}
  }
  return out;
}
function evalRegion(idxs,luma,w,h,transOnly,minH=10,minCnt=160){
  const cnt=idxs.length;if(cnt<minCnt)return null;
  let mnL=255,mxL=0,sum=0,sq=0,mnX=w,mxX=0,mnY=h,mxY=0,b20=0;
  for(let i=0;i<cnt;i++){
    const k=idxs[i],lv=luma[k];
    if(lv<20)b20++;if(lv<mnL)mnL=lv;if(lv>mxL)mxL=lv;sum+=lv;sq+=lv*lv;
    const x=k%w,y=(k/w)|0;if(x<mnX)mnX=x;if(x>mxX)mxX=x;if(y<mnY)mnY=y;if(y>mxY)mxY=y;
  }
  const bw=mxX-mnX+1,bh=mxY-mnY+1,rng=mxL-mnL;
  if(bw<16||bh<minH||b20<Math.max(4,Math.floor(cnt*0.005))||rng<4)return null;
  const rMn=new Int32Array(bh).fill(bw),rMx=new Int32Array(bh).fill(-1);
  for(let i=0;i<cnt;i++){const k=idxs[i],lx=(k%w)-mnX,ly=((k/w)|0)-mnY;if(lx<rMn[ly])rMn[ly]=lx;if(lx>rMx[ly])rMx[ly]=lx;}
  let br=0,sp=0;
  for(let ly=0;ly<bh;ly++){if(rMx[ly]<rMn[ly])continue;const rb=(mnY+ly)*w+mnX;for(let lx=rMn[ly];lx<=rMx[ly];lx++){sp++;if(luma[rb+lx]>=195)br++;}}
  if(!sp||br/sp>0.01)return null;
  const mean=sum/cnt,stdDev=Math.sqrt(Math.max(0,sq/cnt-mean*mean));if(stdDev<1.2)return null;
  const ps=bw*bh,st=new Int16Array(ps).fill(-1),pl=new Float32Array(ps);
  for(let i=0;i<cnt;i++){const k=idxs[i],o=(((k/w)|0)-mnY)*bw+((k%w)-mnX);st[o]=Math.round(Math.pow((luma[k]-mnL)/rng,GAMMA)*255);pl[o]=luma[k];}
  let hE=0,vE=0,hP=0,vP=0;
  for(let y=0;y<bh;y++){
    const ro=y*bw;let ls=0,lx=-999;
    for(let x=0;x<bw;x++){
      const ci=ro+x,c=st[ci];if(c<0){ls=0;continue;}
      if(x>0&&st[ci-1]>=0){const dh=c-st[ci-1];if(Math.abs(dh)>=40&&Math.abs(pl[ci]-pl[ci-1])>=1.5){hE++;const sg=dh>0?1:-1;if(ls&&sg!==ls&&(x-lx)<=14)hP++;ls=sg;lx=x;}}
      if(y>0&&st[ci-bw]>=0&&Math.abs(c-st[ci-bw])>=40&&Math.abs(pl[ci]-pl[ci-bw])>=1.5)vE++;
    }
  }
  for(let x=0;x<bw;x++){
    let ls=0,ly=-999;
    for(let y=1;y<bh;y++){
      const ci=y*bw+x;if(st[ci]<0||st[ci-bw]<0){ls=0;continue;}
      const dv=st[ci]-st[ci-bw];if(Math.abs(dv)>=40&&Math.abs(pl[ci]-pl[ci-bw])>=1.5){const sg=dv>0?1:-1;if(ls&&sg!==ls&&(y-ly)<=14)vP++;ls=sg;ly=y;}
    }
  }
  const ep=hE+vE,ed=ep/cnt;
  const isLeak=ep>=50&&ed>=0.02&&hP>=15&&vP>=10&&(hP+vP)>=35&&((!transOnly&&mean<=DARK_L)||(mean>DARK_L&&mnL<55));
  return{x:mnX,y:mnY,w:bw,h:bh,minLuma:mnL,maxLuma:mxL,mean,stdDev,hPulses:hP,vPulses:vP,edgeDensity:ed,isLeak};
}
function overlap(a,b){
  const ix=Math.max(0,Math.min(a.x+a.w,b.x+b.w)-Math.max(a.x,b.x));
  const iy=Math.max(0,Math.min(a.y+a.h,b.y+b.h)-Math.max(a.y,b.y));
  return(ix*iy)/Math.max(1,Math.min(a.w*a.h,b.w*b.h));
}
function inspectMask(mask,luma,w,h,suspects,transOnly,rad=ERODE_R,minH=10,minCnt=160){
  const n=w*h,er=erodeMask(mask,w,h,rad),vis=new Uint8Array(n),q=new Int32Array(n);let ev=0;
  for(let i=0;i<n;i++){
    if(!er[i]||vis[i])continue;
    let hd=0,tl=0;q[tl++]=i;vis[i]=1;const comp=[];let mnX=w,mxX=0,mnY=h,mxY=0;
    while(hd<tl){
      const cur=q[hd++];comp.push(cur);const x=cur%w,y=(cur/w)|0;
      if(x<mnX)mnX=x;if(x>mxX)mxX=x;if(y<mnY)mnY=y;if(y>mxY)mxY=y;
      if(x>0&&er[cur-1]&&!vis[cur-1]){vis[cur-1]=1;q[tl++]=cur-1;}
      if(x+1<w&&er[cur+1]&&!vis[cur+1]){vis[cur+1]=1;q[tl++]=cur+1;}
      if(y>0&&er[cur-w]&&!vis[cur-w]){vis[cur-w]=1;q[tl++]=cur-w;}
      if(y+1<h&&er[cur+w]&&!vis[cur+w]){vis[cur+w]=1;q[tl++]=cur+w;}
    }
    if(comp.length<minCnt)continue;
    const cw=mxX-mnX+1,ch=mxY-mnY+1,r=evalRegion(comp,luma,w,h,transOnly,minH,minCnt);
    if(r)ev++;
    if(r&&r.isLeak)suspects.push(r);
    else if(cw>TILE_MIN||ch>TILE_MIN){
      for(let ty=mnY;ty<=mxY;ty+=TILE_STEP)for(let tx=mnX;tx<=mxX;tx+=TILE_STEP){
        const tyE=Math.min(h,ty+TILE_SZ),txE=Math.min(w,tx+TILE_SZ);if(txE-tx<16||tyE-ty<minH)continue;
        const tile=[];for(let py=ty;py<tyE;py++){const rb=py*w;for(let px=tx;px<txE;px++)if(er[rb+px])tile.push(rb+px);}
        if(tile.length>=minCnt){const tr=evalRegion(tile,luma,w,h,transOnly,minH,minCnt);if(tr){ev++;if(tr.isLeak&&suspects.every(s=>overlap(tr,s)<0.3))suspects.push(tr);}}
      }
    }
  }
  return ev;
}
export function analyzeImageHighlighterCore(rgba,w,h){
  const n=w*h,luma=new Float32Array(n),dm=new Uint8Array(n),tm=new Uint8Array(n),xrayRgba=new Uint8ClampedArray(n*4);
  for(let i=0;i<n;i++){
    const b=i*4,a=rgba[b+3]/255,inv=255*(1-a),rr=rgba[b]*a+inv,gg=rgba[b+1]*a+inv,bb=rgba[b+2]*a+inv;
    const lv=0.2126*rr+0.7152*gg+0.0722*bb;luma[i]=lv;
    if(lv<DARK_L)dm[i]=1;if(lv<TRANS_L)tm[i]=1;
    if(lv<DARK_L){const v=Math.round(Math.pow(Math.max(0,lv)/DARK_L,GAMMA)*255);xrayRgba[b]=xrayRgba[b+1]=xrayRgba[b+2]=v;}
    else{xrayRgba[b]=Math.round(rr*0.18);xrayRgba[b+1]=Math.round(gg*0.18);xrayRgba[b+2]=Math.round(bb*0.18);}
    xrayRgba[b+3]=255;
  }
  const suspects=[],ts=[],ss=[];
  let ev=inspectMask(dm,luma,w,h,suspects,false)+inspectMask(tm,luma,w,h,ts,true);
  for(const t of ts)if(suspects.every(s=>overlap(t,s)<0.3))suspects.push(t);
  ev+=inspectMask(dm,luma,w,h,ss,false,2,7,120)+inspectMask(tm,luma,w,h,ss,true,2,7,120);
  for(const x of ss)if(x.w>=x.h*2&&suspects.every(s=>overlap(x,s)<0.3))suspects.push(x);
  return{hasHighlighterLeak:suspects.length>0,suspectCount:suspects.length,evaluatedRegions:ev,suspectRegions:suspects.slice(0,8),xrayRgba};
}
export function verifyOpaqueBlackRects(rgba,w,h,rects){
  let nonZeroRgbPixels=0,nonOpaqueAlphaPixels=0;
  for(const r of rects||[]){
    const x0=Math.max(0,Math.floor(r.x)),y0=Math.max(0,Math.floor(r.y));
    const x1=Math.min(w,Math.ceil(r.x+r.w)),y1=Math.min(h,Math.ceil(r.y+r.h));
    for(let y=y0;y<y1;y++)for(let x=x0;x<x1;x++){
      const b=(y*w+x)*4;
      if(rgba[b]!==0||rgba[b+1]!==0||rgba[b+2]!==0)nonZeroRgbPixels++;
      if(rgba[b+3]!==255)nonOpaqueAlphaPixels++;
    }
  }
  return{ok:nonZeroRgbPixels===0&&nonOpaqueAlphaPixels===0,nonZeroRgbPixels,nonOpaqueAlphaPixels};
}
