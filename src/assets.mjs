import page from './web/index.html'
import style from './web/app.css'
import script from './web/app.js'
import subscription from './web/subscription.js'

export const assets = new Map([
  ['/', ['text/html', page]],
  ['/app.css', ['text/css', style]],
  ['/app.js', ['text/javascript', script]],
  ['/subscription.js', ['text/javascript', subscription]],
])
