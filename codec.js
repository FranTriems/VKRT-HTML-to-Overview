// Offline raster-only encoding and decoding. No original HTML execution.
const canvas = document.createElement('canvas');
const ctx = canvas.getContext('2d', {willReadFrequently:true,colorSpace:'srgb'});
const toBytes = async url => {const r=await fetch(url,{cache:'no-store'});if(!r.ok)throw Error('HTTP '+r.status);return new Uint8Array(await r.arrayBuffer());};
const readPNG = async url => {const im=await createImageBitmap(new Blob([await toBytes(url)],{type:'image/png'}));try {canvas.width=im.width;canvas.height=im.height;ctx.drawImage(im,0,0);return ctx.getImageData(0,0,im.width,im.height).data;}finally{im.close();}};
const b64 = a => {let s='';for(let i=0;i<a.length;i+=16384)s+=String.fromCharCode(...a.subarray(i,i+16384));return btoa(s);};
const hash = async a => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',a)),x=>x.toString(16).padStart(2,'0')).join('');
let firstPixels=null,previousPixels=null;
const mseRGB=(a,b)=>{if(a.length!==b.length)throw Error('pixel length drift');let sum=0;for(let p=0;p<a.length;p+=4)for(let c=0;c<3;c++){const e=a[p+c]-b[p+c];sum+=e*e;}return sum/(a.length/4*3);};
window.encodeFrame=async(url,qualities)=>{const a=await readPNG(url);const result={width:canvas.width,height:canvas.height,source_hash:await hash(a),encoded:[],adjacent_mse:previousPixels?mseRGB(a,previousPixels):null};if(!firstPixels)firstPixels=a;previousPixels=a;for(const q of qualities){const b=await new Promise(ok=>canvas.toBlob(ok,'image/webp',q));if(!b||b.type!=='image/webp')throw Error('WebP unsupported');result.encoded.push(b64(new Uint8Array(await b.arrayBuffer())));}return result;};
let decoder=null;
window.openAnimation=async url=>{if(decoder)decoder.close();decoder=new ImageDecoder({data:await toBytes(url),type:'image/webp',preferAnimation:true});await decoder.tracks.ready;const t=decoder.tracks.selectedTrack;return {count:t.frameCount,animated:t.animated,repeat:t.repetitionCount===Infinity?'infinite':t.repetitionCount};};
window.closeAnimation=()=>{if(decoder)decoder.close();decoder=null;return true;};
window.compareFrame=async(url,i,rect)=>{const a=await readPNG(url),w=canvas.width,h=canvas.height;const x=await decoder.decode({frameIndex:i,completeFramesOnly:true});let duration;try{if(x.image.displayWidth!==w||x.image.displayHeight!==h)throw Error('dimension drift');ctx.clearRect(0,0,w,h);ctx.drawImage(x.image,0,0);duration=x.image.duration;}finally{x.image.close();}const b=ctx.getImageData(0,0,w,h).data;let s=0,r=0,n=0,m=0,alpha=0,different=0;const [x0,y0,x1,y1]=rect;for(let p=0;p<a.length;p+=4){let pixelChanged=false;const px=(p/4)%w,py=Math.floor(p/4/w),roi=px>=x0&&px<x1&&py>=y0&&py<y1;for(let c=0;c<3;c++){const d=Math.abs(a[p+c]-b[p+c]);s+=d*d;m=Math.max(m,d);pixelChanged||=d!==0;if(roi){r+=d*d;n++;}}if(pixelChanged)different++;if(a[p+3]!==b[p+3])alpha++;}return {source_hash:await hash(a),decoded_hash:await hash(b),duration_us:duration,complete:x.complete,changed_pixels:different,alpha_differences:alpha,rgb_mse:s/(w*h*3),roi_mse:n?r/n:0,max_channel_error:m};};

window.seamMSE=()=>mseRGB(firstPixels,previousPixels);
