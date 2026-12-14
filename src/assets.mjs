import qr from '../node_modules/qrcode-generator/dist/qrcode.mjs'
import page from './web/index.html'
import style from './web/app.css'
import feedStyle from './web/feed.css'
import feedScript from './web/feed.js'
import script from './web/app.js'
import subscription from './web/subscription.js'

export const assets = new Map([
  ['/', ['text/html', page]],
  ['/feed.css', ['text/css', feedStyle]],
  ['/app.css', ['text/css', style]],
  ['/qr.js', ['text/javascript', qr]],
  ['/feed.js', ['text/javascript', feedScript]],
  ['/app.js', ['text/javascript', script]],
  ['/subscription.js', ['text/javascript', subscription]],
])
