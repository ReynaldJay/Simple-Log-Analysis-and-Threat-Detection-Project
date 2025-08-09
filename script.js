(() => {
  const body = document.body;
  const modeToggle = document.getElementById('modeToggle');
  const logInput = document.getElementById('logInput');
  const fileInput = document.getElementById('fileInput');
  const analyzeBtn = document.getElementById('analyzeBtn');
  const clearBtn = document.getElementById('clearBtn');
  const logsList = document.getElementById('logsList');
  const logCounter = document.getElementById('logCounter');
  const filterButtons = document.querySelectorAll('.filter-btn');
  const exportButtons = document.querySelectorAll('.export-buttons button');
  const ctx = document.getElementById('eventsChart').getContext('2d');
  const chartLegendDiv = document.getElementById('chartLegend');

  // Store all logs here
  let allLogs = [];
  // Current filtered logs (shown)
  let filteredLogs = [];
  // Current filter ('all', 'threats', 'safe')
  let currentFilter = 'all';
  // Chart instance
  let chart;

  // Define threat categories with keywords and color keys
  const threatCategories = [
    {
      name: 'Critical',
      colorClass: 'status-red',
      colorHexVar: '--red-color',
      keywords: ['malware', 'intrusion', 'attack', 'ransomware', 'trojan', 'worm', 'exploit']
    },
    {
      name: 'Warning',
      colorClass: 'status-orange',
      colorHexVar: '--orange-color',
      keywords: ['unauthorized', 'denied', 'alert', 'blocked', 'phishing', 'sql injection', 'brute force']
    },
    {
      name: 'Suspicious',
      colorClass: 'status-yellow',
      colorHexVar: '--yellow-color',
      keywords: ['fail', 'error', 'warning', 'high cpu', 'memory usage', 'disk space']
    }
  ];

  // Assign category based on message content
  function categorizeLog(message) {
    const msgLower = message.toLowerCase();
    for (const cat of threatCategories) {
      if (cat.keywords.some(kw => msgLower.includes(kw))) {
        return cat;
      }
    }
    return null; // safe
  }

  // Dark/light mode toggle and persistence
  function setMode(light) {
    if (light) {
      body.classList.add('light');
      modeToggle.classList.add('light');
      localStorage.setItem('mode', 'light');
    } else {
      body.classList.remove('light');
      modeToggle.classList.remove('light');
      localStorage.setItem('mode', 'dark');
    }
  }
  modeToggle.addEventListener('click', () => {
    setMode(!body.classList.contains('light'));
  });
  setMode(localStorage.getItem('mode') === 'light');

  // Load file content into textarea
  fileInput.addEventListener('change', (e) => {
    const file = e.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      logInput.value = reader.result;
    };
    reader.readAsText(file);
  });

  // Parse logs from textarea into structured array
  function parseLogs(rawText) {
    const lines = rawText.split(/\r?\n/).filter(line => line.trim() !== '');
    return lines.map(line => {
      const category = categorizeLog(line);
      return {
        raw: line,
        category,
        status: category ? 'threat' : 'safe',
        colorClass: category ? category.colorClass : 'status-safe',
      };
    });
  }

  // Render logs list based on filteredLogs
  function renderLogs() {
    logsList.innerHTML = '';
    const toShow = filteredLogs.length > 0 ? filteredLogs : allLogs;
    if (toShow.length === 0) {
      logsList.textContent = 'No logs to display.';
      logCounter.textContent = 'No logs analyzed yet.';
      updateChart([]);
      return;
    }

    // Filter logs according to currentFilter
    let displayedLogs;
    switch(currentFilter) {
      case 'threats':
        displayedLogs = toShow.filter(log => log.status === 'threat');
        break;
      case 'safe':
        displayedLogs = toShow.filter(log => log.status === 'safe');
        break;
      default:
        displayedLogs = toShow;
    }

    if (displayedLogs.length === 0) {
      logsList.textContent = 'No logs match the current filter.';
      logCounter.textContent = `0 Threats found out of 0 logs.`;
      updateChart([]);
      return;
    }

    // Populate logsList
    for (const log of displayedLogs) {
      const div = document.createElement('div');
      div.className = 'log-item';
      const indicator = document.createElement('div');
      indicator.className = `status-indicator ${log.colorClass}`;
      div.appendChild(indicator);
      const text = document.createElement('div');
      text.textContent = log.raw;
      div.appendChild(text);
      logsList.appendChild(div);
    }

    // Update counter
    const total = displayedLogs.length;
    const threatsCount = displayedLogs.filter(l => l.status === 'threat').length;
    logCounter.textContent = `${threatsCount} Threat${threatsCount !== 1 ? 's' : ''} found out of ${total} log${total !== 1 ? 's' : ''}.`;

    // Update chart with displayed logs
    updateChart(displayedLogs);
  }

  // Chart update function
  function updateChart(logs) {
    // Count events by date-time and category
    const counts = {
      Critical: {},
      Warning: {},
      Suspicious: {},
      Safe: {}
    };

    // Helper to get date-time label from log (extract timestamp if possible)
    function getDateTimeLabel(log) {
      const tsMatch = log.raw.match(/(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})/);
      return tsMatch ? tsMatch[1] : 'Unknown';
    }

    for (const log of logs) {
      const dt = getDateTimeLabel(log);
      const catName = log.category ? log.category.name : 'Safe';
      counts[catName][dt] = (counts[catName][dt] || 0) + 1;
    }

    // Collect all date-times sorted
    const allDateTimes = new Set();
    Object.values(counts).forEach(catCounts => {
      Object.keys(catCounts).forEach(dt => allDateTimes.add(dt));
    });
    const sortedDateTimes = [...allDateTimes].sort();

    // Build datasets for ChartJS
    const datasets = [
      {
        label: 'Critical',
        data: sortedDateTimes.map(dt => counts.Critical[dt] || 0),
        borderColor: getComputedStyle(body).getPropertyValue('--red-color').trim(),
        backgroundColor: getComputedStyle(body).getPropertyValue('--red-color').trim() + '66',
        fill: true,
        tension: 0.3
      },
      {
        label: 'Warning',
        data: sortedDateTimes.map(dt => counts.Warning[dt] || 0),
        borderColor: getComputedStyle(body).getPropertyValue('--orange-color').trim(),
        backgroundColor: getComputedStyle(body).getPropertyValue('--orange-color').trim() + '66',
        fill: true,
        tension: 0.3
      },
      {
        label: 'Suspicious',
        data: sortedDateTimes.map(dt => counts.Suspicious[dt] || 0),
        borderColor: getComputedStyle(body).getPropertyValue('--yellow-color').trim(),
        backgroundColor: getComputedStyle(body).getPropertyValue('--yellow-color').trim() + '66',
        fill: true,
        tension: 0.3
      },
      {
        label: 'Safe',
        data: sortedDateTimes.map(dt => counts.Safe[dt] || 0),
        borderColor: getComputedStyle(body).getPropertyValue('--safe-color').trim(),
        backgroundColor: getComputedStyle(body).getPropertyValue('--safe-color').trim() + '44',
        fill: true,
        tension: 0.3
      },
    ];

    // Render legend above chart
    chartLegendDiv.innerHTML = datasets.map(d => {
      return `<span style="display:inline-block; margin-right:1rem; color:${d.borderColor};">
        &#9679; ${d.label}
      </span>`;
    }).join('');

    if (chart) {
      chart.data.labels = sortedDateTimes;
      chart.data.datasets = datasets;
      chart.update();
    } else {
      chart = new Chart(ctx, {
        type: 'line',
        data: {
          labels: sortedDateTimes,
          datasets: datasets,
        },
        options: {
          responsive: true,
          plugins: {
            legend: { display: false },
            tooltip: {
              mode: 'index',
              intersect: false,
            }
          },
          interaction: {
            mode: 'nearest',
            intersect: false
          },
          scales: {
            x: {
              ticks: {
                color: getComputedStyle(body).color,
                maxRotation: 45,
                minRotation: 45,
                autoSkip: true,
                maxTicksLimit: 10,
              },
              title: {
                display: true,
                text: 'Date & Time',
                color: getComputedStyle(body).color,
              }
            },
            y: {
              beginAtZero: true,
              ticks: {
                color: getComputedStyle(body).color,
              },
              title: {
                display: true,
                text: 'Event Count',
                color: getComputedStyle(body).color,
              }
            }
          }
        }
      });
    }
  }

  // Analyze button event
  analyzeBtn.addEventListener('click', () => {
    if (!logInput.value.trim()) {
      alert('Please paste or load some logs before analyzing.');
      return;
    }
    allLogs = parseLogs(logInput.value);
    filteredLogs = [...allLogs];
    currentFilter = 'all';
    setFilterButtonActive('all');
    renderLogs();
  });

  // Clear button event
  clearBtn.addEventListener('click', () => {
    logInput.value = '';
    fileInput.value = '';
    allLogs = [];
    filteredLogs = [];
    currentFilter = 'all';
    setFilterButtonActive('all');
    renderLogs();
  });

  // Filter buttons event
  filterButtons.forEach(btn => {
    btn.addEventListener('click', () => {
      const filter = btn.getAttribute('data-filter');
      currentFilter = filter;
      setFilterButtonActive(filter);
      renderLogs();
    });
  });

  function setFilterButtonActive(filter) {
    filterButtons.forEach(b => {
      b.classList.toggle('active', b.getAttribute('data-filter') === filter);
    });
  }

  // Export functions
  function exportLogs(format) {
    if (allLogs.length === 0) {
      alert('No logs to export. Please analyze logs first.');
      return;
    }
    // Filter logs according to currentFilter
    let exportLogsArr = [];
    switch(currentFilter) {
      case 'threats':
        exportLogsArr = allLogs.filter(log => log.status === 'threat');
        break;
      case 'safe':
        exportLogsArr = allLogs.filter(log => log.status === 'safe');
        break;
      default:
        exportLogsArr = allLogs;
    }
    if (exportLogsArr.length === 0) {
      alert('No logs match the current filter for export.');
      return;
    }

    let content = '';
    let mime = 'text/plain';
    let filename = `logs_export.${format}`;

    switch(format) {
      case 'csv':
        // CSV: timestamp, status, category, message
        content = 'Timestamp,Status,Category,Message\n' + exportLogsArr.map(log => {
          const tsMatch = log.raw.match(/^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})/);
          const timestamp = tsMatch ? tsMatch[1] : '';
          return `"${timestamp}","${log.status}","${log.category ? log.category.name : 'Safe'}","${log.raw.replace(/"/g, '""')}"`;
        }).join('\n');
        mime = 'text/csv';
        break;
      case 'json':
        content = JSON.stringify(exportLogsArr.map(log => ({
          timestamp: (log.raw.match(/^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})/) || [])[1] || '',
          status: log.status,
          category: log.category ? log.category.name : 'Safe',
          message: log.raw
        })), null, 2);
        mime = 'application/json';
        break;
      case 'log':
      case 'txt':
        content = exportLogsArr.map(log => log.raw).join('\n');
        mime = 'text/plain';
        break;
      case 'xml':
        content = `<logs>\n` + exportLogsArr.map(log => {
          const ts = (log.raw.match(/^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})/) || [])[1] || '';
          const cat = log.category ? log.category.name : 'Safe';
          return `  <log>\n    <timestamp>${escapeXml(ts)}</timestamp>\n    <status>${escapeXml(log.status)}</status>\n    <category>${escapeXml(cat)}</category>\n    <message>${escapeXml(log.raw)}</message>\n  </log>`;
        }).join('\n') + `\n</logs>`;
        mime = 'application/xml';
        break;
    }

    const blob = new Blob([content], {type: mime});
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  function escapeXml(unsafe) {
    return unsafe.replace(/[<>&'"]/g, c => {
      switch (c) {
        case '<': return '&lt;';
        case '>': return '&gt;';
        case '&': return '&amp;';
        case '\'': return '&apos;';
        case '"': return '&quot;';
      }
    });
  }

  exportButtons.forEach(btn => {
    btn.addEventListener('click', () => {
      const fmt = btn.getAttribute('data-format');
      exportLogs(fmt);
    });
  });

  // Initial render with empty logs
  renderLogs();

})();
